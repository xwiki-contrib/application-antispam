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

import jakarta.inject.Inject;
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
 * installed by the new version. Pages already moved are skipped, so running it again changes nothing.
 *
 * @version $Id$
 * @since 1.14
 */
@Component(roles = CodeSpaceMigration.class)
@Singleton
public class CodeSpaceMigration
{
    private static final String MAIN_WIKI = "xwiki";

    private static final String ANTISPAM_SPACE = "AntiSpam";

    private static final SpaceReference OLD_SPACE_REFERENCE =
        new SpaceReference(ANTISPAM_SPACE, new WikiReference(MAIN_WIKI));

    private static final SpaceReference CODE_SPACE_REFERENCE = new SpaceReference("Code", OLD_SPACE_REFERENCE);

    /**
     * The pages holding data that the older versions kept directly in the {@code AntiSpam} space: the lists shipped
     * by the application, which the administrators edit, and the old log.
     */
    private static final List<String> MOVED_PAGES =
        List.of("Keywords", "Excludes", "KnownUsers", "KnownGroups", "IPAddresses", "DisabledUsers", "Logs");

    private static final String CONFIG_PAGE = "AntiSpamConfig";

    private static final String CONFIG_CLASS = "AntiSpamConfigClass";

    private static final LocalDocumentReference SHEET_BINDING_CLASS =
        new LocalDocumentReference("XWiki", "DocumentSheetBinding");

    private static final String SHEET = "sheet";

    private static final String OLD_SHEET = "AntiSpam.AntiSpamSheet";

    private static final String NEW_SHEET = "AntiSpam.Code.AntiSpamSheet";

    private static final String COMMENT = "Moved to the AntiSpam.Code space";

    @Inject
    private Provider<XWikiContext> contextProvider;

    @Inject
    private QueryManager queryManager;

    @Inject
    private Logger logger;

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
        xcontext.setWikiReference(OLD_SPACE_REFERENCE.getWikiReference());
        try {
            for (String pageName : getPagesToMove()) {
                movePage(pageName, xcontext);
            }
            migrateConfiguration(xcontext);
        } catch (QueryException | XWikiException e) {
            throw new AntiSpamException("Failed to move the AntiSpam pages to the AntiSpam.Code space", e);
        } finally {
            xcontext.setWikiReference(currentWiki);
        }
    }

    private List<String> getPagesToMove() throws QueryException
    {
        List<String> pageNames = new ArrayList<>(MOVED_PAGES);
        // The keywords specific to a wiki are in pages named after it, which the administrators create.
        Query query = this.queryManager.createQuery(
            "select doc.name from XWikiDocument doc where doc.space = :space and doc.name like :name", Query.HQL);
        query.bindValue("space", ANTISPAM_SPACE);
        query.bindValue("name", "Keywords-%");
        query.setWiki(MAIN_WIKI);
        List<String> wikiKeywordsPages = query.execute();
        pageNames.addAll(wikiKeywordsPages);
        return pageNames;
    }

    private void movePage(String pageName, XWikiContext xcontext) throws XWikiException, AntiSpamException
    {
        XWiki xwiki = xcontext.getWiki();
        DocumentReference oldReference = new DocumentReference(pageName, OLD_SPACE_REFERENCE);
        if (xwiki.getDocument(oldReference, xcontext).isNew()) {
            return;
        }
        DocumentReference newReference = new DocumentReference(pageName, CODE_SPACE_REFERENCE);
        // The page installed by the new version, replaced by the moved one, only gives its title.
        String installedTitle = xwiki.getDocument(newReference, xcontext).getTitle();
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
        for (BaseObject binding : movedDocument.getXObjects(SHEET_BINDING_CLASS)) {
            if (binding != null && OLD_SHEET.equals(binding.getStringValue(SHEET))) {
                binding.setStringValue(SHEET, NEW_SHEET);
            }
        }
        xwiki.saveDocument(movedDocument, COMMENT, xcontext);
        this.logger.info("Moved [{}] to [{}]", oldReference, newReference);
    }

    private void migrateConfiguration(XWikiContext xcontext) throws XWikiException
    {
        XWiki xwiki = xcontext.getWiki();
        DocumentReference oldReference = new DocumentReference(CONFIG_PAGE, OLD_SPACE_REFERENCE);
        XWikiDocument oldDocument = xwiki.getDocument(oldReference, xcontext);
        BaseObject oldConfig = oldDocument.getXObject(new LocalDocumentReference(ANTISPAM_SPACE, CONFIG_CLASS));
        if (!oldDocument.isNew() && oldConfig != null) {
            DocumentReference newReference = new DocumentReference(CONFIG_PAGE, CODE_SPACE_REFERENCE);
            XWikiDocument newDocument = xwiki.getDocument(newReference, xcontext).clone();
            DocumentReference newClass = new DocumentReference(CONFIG_CLASS, CODE_SPACE_REFERENCE);
            BaseObject newConfig = newDocument.getXObject(newClass, true, xcontext);
            for (String propertyName : oldConfig.getPropertyList()) {
                BaseProperty<?> property = (BaseProperty<?>) oldConfig.get(propertyName);
                if (property != null) {
                    newConfig.safeput(propertyName, property.clone());
                }
            }
            xwiki.saveDocument(newDocument, String.format("Configuration copied from [%s]", oldReference),
                xcontext);
            xwiki.deleteDocument(oldDocument, xcontext);
            this.logger.info("Copied the configuration of [{}] to [{}]", oldReference, newReference);
        }
    }
}
