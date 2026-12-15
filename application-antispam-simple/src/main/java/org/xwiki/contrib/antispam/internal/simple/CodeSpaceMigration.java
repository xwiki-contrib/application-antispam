/*
 * See the NOTICE file distributed with this work for additional
 * information regarding copyright ownership.
 *
 * This is free software; you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License as
 * published by the Free Software Foundation; either version 2.1 of
 * the License, or (at your option) any later version.
 *
 * This software is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this software; if not, write to the Free
 * Software Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA
 * 02110-1301 USA, or see the FSF site: http://www.fsf.org.
 */
package org.xwiki.contrib.antispam.internal.simple;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.inject.Provider;
import jakarta.inject.Singleton;

import org.slf4j.Logger;
import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.LocalDocumentReference;
import org.xwiki.model.reference.SpaceReference;
import org.xwiki.model.reference.WikiReference;
import org.xwiki.query.Query;
import org.xwiki.query.QueryException;
import org.xwiki.query.QueryManager;
import org.xwiki.user.UserReference;
import org.xwiki.user.UserReferenceResolver;
import org.xwiki.wiki.descriptor.WikiDescriptorManager;

import com.xpn.xwiki.XWiki;
import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.XWikiException;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;
import com.xpn.xwiki.objects.BaseProperty;

/**
 * Moves the pages that an older version of the application kept directly in the {@code AntiSpam} space of the main
 * wiki to the {@code AntiSpam.Code} space, where the application now reads them: the lists edited by the
 * administrators keep their content and history, and the configuration values are copied to the configuration page
 * installed by the new version.
 * <p>
 * A page of the {@code AntiSpam.Code} space is only replaced while it is still the version installed with the
 * application: once edited, it holds data more recent than the old page, which is then left where it is.
 *
 * @version $Id$
 * @since 1.14.0
 */
@Component(roles = CodeSpaceMigration.class)
@Singleton
public class CodeSpaceMigration
{
    private static final String ANTISPAM_SPACE = "AntiSpam";

    private static final String CODE_SPACE = "Code";

    /**
     * The pages holding data that the older versions kept directly in the {@code AntiSpam} space: the lists shipped
     * by the application, which the administrators edit, and the old log.
     */
    private static final List<String> MOVED_PAGES =
        List.of("Keywords", "Excludes", "KnownUsers", "KnownGroups", "IPAddresses", "DisabledUsers", "Logs");

    /**
     * The instructions, at the top of the lists, that the new version rewrote: they are replaced by the new ones when
     * they weren't modified, so that the administrators learn what the lists now accept.
     */
    private static final Map<String, List<String>> OLD_INSTRUCTIONS = Map.of(
        "Keywords", List.of("# Add keywords/sentences that should be considered as spam content (one per line).",
            "# You can use regexes, for example:", "#   avast.*phone support"),
        "Excludes", List.of("# List of full references of spaces to excludes during spam checking.", "# Example:",
            "#   wiki:space"));

    private static final String COMMENT_PREFIX = "#";

    private static final String LINE_SEPARATOR = "\n";

    private static final String LINE_SPLIT = "\\r?\\n";

    private static final String CONFIG_PAGE = "AntiSpamConfig";

    private static final String CONFIG_CLASS = "AntiSpamConfigClass";

    private static final LocalDocumentReference SHEET_BINDING_CLASS =
        new LocalDocumentReference("XWiki", "DocumentSheetBinding");

    private static final String SHEET = "sheet";

    private static final String OLD_SHEET = "AntiSpam.AntiSpamSheet";

    private static final String NEW_SHEET = "AntiSpam.Code.AntiSpamSheet";

    private static final String COMMENT = "Moved to the AntiSpam.Code space";

    /**
     * The version of a page that has not been edited since it was created, by the installation of the application.
     */
    private static final String INSTALLED_VERSION = "1.1";

    @Inject
    private Provider<XWikiContext> contextProvider;

    @Inject
    private QueryManager queryManager;

    @Inject
    private WikiDescriptorManager wikiDescriptorManager;

    @Inject
    @Named("document")
    private UserReferenceResolver<DocumentReference> userReferenceResolver;

    @Inject
    private Logger logger;

    /**
     * Says whether the migration has something to move. A list left because its new page was edited keeps this
     * {@code true}: each upgrade then tries to move it again and logs why it can't.
     *
     * @return {@code true} when the {@code AntiSpam} space of the main wiki still holds pages to move or the old
     *     configuration
     * @throws AntiSpamException when the pages can't be checked
     */
    public boolean isNeeded() throws AntiSpamException
    {
        XWikiContext xcontext = this.contextProvider.get();
        SpaceReference oldSpace =
            new SpaceReference(ANTISPAM_SPACE, new WikiReference(this.wikiDescriptorManager.getMainWikiId()));
        try {
            for (String pageName : getPagesToMove(oldSpace)) {
                if (xcontext.getWiki().exists(new DocumentReference(pageName, oldSpace), xcontext)) {
                    return true;
                }
            }
            return xcontext.getWiki().exists(new DocumentReference(CONFIG_PAGE, oldSpace), xcontext);
        } catch (QueryException | XWikiException e) {
            throw new AntiSpamException("Failed to look for the AntiSpam pages to move to the AntiSpam.Code space", e);
        }
    }

    /**
     * Moves the pages of the application from the {@code AntiSpam} space to the {@code AntiSpam.Code} space of the
     * main wiki.
     *
     * @throws AntiSpamException when a page fails to be moved
     */
    public void migrate() throws AntiSpamException
    {
        XWikiContext xcontext = this.contextProvider.get();
        WikiReference currentWiki = xcontext.getWikiReference();
        SpaceReference oldSpace =
            new SpaceReference(ANTISPAM_SPACE, new WikiReference(this.wikiDescriptorManager.getMainWikiId()));
        xcontext.setWikiReference(oldSpace.getWikiReference());
        try {
            for (String pageName : getPagesToMove(oldSpace)) {
                movePage(pageName, oldSpace, xcontext);
            }
            migrateConfiguration(oldSpace, xcontext);
        } catch (QueryException | XWikiException e) {
            throw new AntiSpamException("Failed to move the AntiSpam pages to the AntiSpam.Code space", e);
        } finally {
            xcontext.setWikiReference(currentWiki);
        }
    }

    private List<String> getPagesToMove(SpaceReference oldSpace) throws QueryException
    {
        List<String> pageNames = new ArrayList<>(MOVED_PAGES);
        // The keywords specific to a wiki are in pages named after it, which the administrators create.
        Query query = this.queryManager.createQuery(
            "select doc.name from XWikiDocument doc where doc.space = :space and doc.name like :name", Query.HQL);
        query.bindValue("space", ANTISPAM_SPACE);
        query.bindValue("name", "Keywords-%");
        query.setWiki(oldSpace.getWikiReference().getName());
        List<String> wikiKeywordsPages = query.execute();
        pageNames.addAll(wikiKeywordsPages);
        return pageNames;
    }

    private void movePage(String pageName, SpaceReference oldSpace, XWikiContext xcontext)
        throws XWikiException, AntiSpamException
    {
        XWiki xwiki = xcontext.getWiki();
        DocumentReference oldReference = new DocumentReference(pageName, oldSpace);
        if (xwiki.getDocument(oldReference, xcontext).isNew()) {
            return;
        }
        DocumentReference newReference = new DocumentReference(pageName, new SpaceReference(CODE_SPACE, oldSpace));
        XWikiDocument installedDocument = xwiki.getDocument(newReference, xcontext);
        if (isEdited(installedDocument, oldReference)) {
            return;
        }
        // The page installed by the new version, replaced by the moved one, only gives its title.
        String installedTitle = installedDocument.getTitle();
        String installedContent = installedDocument.isNew() ? null : installedDocument.getContent();
        if (!xwiki.renameDocument(oldReference, newReference, true, Collections.emptyList(),
            Collections.emptyList(), xcontext))
        {
            throw new AntiSpamException(String.format("Failed to move [%s] to [%s]", oldReference, newReference));
        }

        XWikiDocument movedDocument = xwiki.getDocument(newReference, xcontext).clone();
        movedDocument.setHidden(true);
        if (movedDocument.getTitle().isEmpty()) {
            movedDocument.setTitle(installedTitle);
        }
        updateInstructions(movedDocument, installedContent);
        for (BaseObject binding : movedDocument.getXObjects(SHEET_BINDING_CLASS)) {
            if (binding != null && OLD_SHEET.equals(binding.getStringValue(SHEET))) {
                binding.setStringValue(SHEET, NEW_SHEET);
            }
        }
        saveAsCurrentUser(movedDocument, COMMENT, xcontext);
        this.logger.info("Moved [{}] to [{}]", oldReference, newReference);
    }

    /**
     * Replace the instructions at the top of a moved list by the ones of the installed page, when they are the ones of
     * the previous version (trailing spaces aside). The lines of the administrators are kept as they are.
     */
    private void updateInstructions(XWikiDocument movedDocument, String installedContent)
    {
        List<String> oldInstructions = OLD_INSTRUCTIONS.get(movedDocument.getDocumentReference().getName());
        if (oldInstructions == null || installedContent == null) {
            return;
        }
        List<String> lines = List.of(movedDocument.getContent().split(LINE_SPLIT, -1));
        if (lines.size() < oldInstructions.size()) {
            return;
        }
        for (int i = 0; i < oldInstructions.size(); i++) {
            if (!oldInstructions.get(i).equals(lines.get(i).stripTrailing())) {
                return;
            }
        }
        List<String> newLines = new ArrayList<>();
        for (String installedLine : installedContent.split(LINE_SPLIT)) {
            if (!installedLine.startsWith(COMMENT_PREFIX)) {
                break;
            }
            newLines.add(installedLine);
        }
        newLines.addAll(lines.subList(oldInstructions.size(), lines.size()));
        movedDocument.setContent(String.join(LINE_SEPARATOR, newLines));
    }

    private void migrateConfiguration(SpaceReference oldSpace, XWikiContext xcontext) throws XWikiException
    {
        XWiki xwiki = xcontext.getWiki();
        DocumentReference oldReference = new DocumentReference(CONFIG_PAGE, oldSpace);
        XWikiDocument oldDocument = xwiki.getDocument(oldReference, xcontext);
        BaseObject oldConfig = oldDocument.getXObject(new LocalDocumentReference(ANTISPAM_SPACE, CONFIG_CLASS));
        if (oldDocument.isNew() || oldConfig == null) {
            return;
        }
        SpaceReference codeSpace = new SpaceReference(CODE_SPACE, oldSpace);
        DocumentReference newReference = new DocumentReference(CONFIG_PAGE, codeSpace);
        XWikiDocument installedDocument = xwiki.getDocument(newReference, xcontext);
        if (isEdited(installedDocument, oldReference)) {
            return;
        }
        XWikiDocument newDocument = installedDocument.clone();
        BaseObject newConfig =
            newDocument.getXObject(new DocumentReference(CONFIG_CLASS, codeSpace), true, xcontext);
        for (String propertyName : oldConfig.getPropertyList()) {
            BaseProperty<?> property = (BaseProperty<?>) oldConfig.get(propertyName);
            if (property != null) {
                newConfig.safeput(propertyName, property.clone());
            }
        }
        saveAsCurrentUser(newDocument, String.format("Configuration copied from [%s]", oldReference), xcontext);
        xwiki.deleteDocument(oldDocument, xcontext);
        this.logger.info("Copied the configuration of [{}] to [{}]", oldReference, newReference);
    }

    private boolean isEdited(XWikiDocument installedDocument, DocumentReference oldReference)
    {
        if (!installedDocument.isNew() && !INSTALLED_VERSION.equals(installedDocument.getVersion())) {
            this.logger.warn("[{}] was edited since the application was installed: [{}] is left where it is, its "
                + "content has to be merged by hand if needed", installedDocument.getDocumentReference(),
                oldReference);
            return true;
        }
        return false;
    }

    private void saveAsCurrentUser(XWikiDocument document, String comment, XWikiContext xcontext)
        throws XWikiException
    {
        // The content is unchanged: only the metadata is attributed to the user who installed the application.
        UserReference user = this.userReferenceResolver.resolve(xcontext.getUserReference());
        document.getAuthors().setOriginalMetadataAuthor(user);
        document.getAuthors().setEffectiveMetadataAuthor(user);
        xcontext.getWiki().saveDocument(document, comment, xcontext);
    }
}
