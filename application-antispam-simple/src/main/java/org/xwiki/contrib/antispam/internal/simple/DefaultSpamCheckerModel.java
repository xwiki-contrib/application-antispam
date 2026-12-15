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

import java.io.StringReader;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.List;

import javax.inject.Inject;
import javax.inject.Named;
import javax.inject.Provider;
import javax.inject.Singleton;

import org.apache.commons.io.IOUtils;
import org.apache.commons.lang3.exception.ExceptionUtils;
import org.apache.commons.lang3.StringUtils;
import org.slf4j.Logger;
import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.model.EntityType;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.DocumentReferenceResolver;
import org.xwiki.model.reference.EntityReference;
import org.xwiki.model.reference.EntityReferenceSerializer;
import org.xwiki.model.reference.SpaceReference;
import org.xwiki.model.reference.WikiReference;
import org.xwiki.rendering.syntax.Syntax;
import org.xwiki.user.SuperAdminUserReference;

import com.xpn.xwiki.XWiki;
import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.XWikiException;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;

@Component
@Singleton
public class DefaultSpamCheckerModel implements SpamCheckerModel
{
    private static final String ANTISPAM_SPACE = "AntiSpam";

    private static final String MAIN_WIKI = "xwiki";

    /**
     * The space holding the application's technical pages and configuration.
     */
    private static final SpaceReference CODE_SPACE_REFERENCE =
        new SpaceReference("Code", new SpaceReference(ANTISPAM_SPACE, new WikiReference(MAIN_WIKI)));

    private static final DocumentReference ADDRESSES_DOCUMENT_REFERENCE =
        new DocumentReference("IPAddresses", CODE_SPACE_REFERENCE);

    private static final DocumentReference KEYWORDS_DOCUMENT_REFERENCE =
        new DocumentReference("Keywords", CODE_SPACE_REFERENCE);

    private static final DocumentReference DISABLED_USERS_DOCUMENT_REFERENCE =
        new DocumentReference("DisabledUsers", CODE_SPACE_REFERENCE);

    private static final DocumentReference CONFIG_DOCUMENT_REFERENCE =
        new DocumentReference("AntiSpamConfig", CODE_SPACE_REFERENCE);

    private static final EntityReference USER_XCLASS_REFERENCE = new EntityReference("XWikiUsers",
        EntityType.DOCUMENT, new EntityReference("XWiki", EntityType.SPACE));

    private static final DocumentReference CONFIG_XCLASS_REFERENCE =
        new DocumentReference("AntiSpamConfigClass", CODE_SPACE_REFERENCE);

    private static final DocumentReference EXCLUDES_DOCUMENT_REFERENCE =
        new DocumentReference("Excludes", CODE_SPACE_REFERENCE);

    private static final DocumentReference KNOWN_USER_REFERENCES =
        new DocumentReference("KnownUsers", CODE_SPACE_REFERENCE);

    private static final DocumentReference KNOWN_GROUP_REFERENCES =
        new DocumentReference("KnownGroups", CODE_SPACE_REFERENCE);

    private static final DocumentReference ALLOWED_DOMAINS_DOCUMENT_REFERENCE =
        new DocumentReference("AllowedDomains", CODE_SPACE_REFERENCE);

    private static final int DEFAULT_TRUSTED_USER_MINIMUM_CONTRIBUTIONS = 1;

    private static final int DEFAULT_DISABLED_USER_DELETION_DELAY = 30;

    private static final int DEFAULT_INACTIVE_USER_DELETION_DELAY = 0;

    /**
     * Held while the Banned IP Addresses page is read, modified and saved: two spam saves at the same time would
     * otherwise both read the same version and the second save would lose the line added by the first one. This lock
     * only covers the saves done on this cluster node, by this installation of the extension (one for the whole farm
     * usually, but one per wiki when it's installed on each wiki).
     */
    private final Object addressesLock = new Object();

    /**
     * Held while the Disabled Users page is read, modified and saved, for the same reason as {@link #addressesLock}.
     */
    private final Object disabledUsersLock = new Object();

    @Inject
    private Logger logger;

    @Inject
    private Provider<XWikiContext> contextProvider;

    @Inject
    private EntityReferenceSerializer<String> entityReferenceSerializer;

    @Inject
    @Named("user")
    private DocumentReferenceResolver<String> userDocumentReferenceResolver;

    @Override
    public List<String> getSpamAddresses()
    {
        return getDocumentContent(ADDRESSES_DOCUMENT_REFERENCE);
    }

    @Override
    public List<String> getSpamKeywords()
    {
        List<String> keywords;
        try {
            XWikiContext xcontext = getXWikiContext();
            // Is there a current-wiki-specific keywords list?
            DocumentReference wikiKeywordsReference = new DocumentReference(
                String.format("Keywords-%s", xcontext.getWikiId()), CODE_SPACE_REFERENCE);
            XWikiDocument keywordsDocument = getDocument(wikiKeywordsReference, xcontext);
            if (keywordsDocument.isNew()) {
                keywordsDocument = getDocument(KEYWORDS_DOCUMENT_REFERENCE, xcontext);
            }
            // Parse the Keywords from the content, ignoring comments
            keywords = parseContentByLine(keywordsDocument.getContent());
        } catch (Exception e) {
            this.logger.warn("Failed to get document containing spam keywords [{}]. Root reason: [{}]",
                KEYWORDS_DOCUMENT_REFERENCE, ExceptionUtils.getRootCauseMessage(e));
            keywords = Collections.emptyList();
        }
        return keywords;
    }

    @Override
    public List<String> parseKeywords(String content)
    {
        return parseContentByLine(content);
    }

    @Override
    public void logSpamAddress(String ip) throws AntiSpamException
    {
        synchronized (this.addressesLock) {
            try {
                XWikiContext xcontext = getXWikiContext();
                XWikiDocument addressDocument = getDocumentForUpdate(ADDRESSES_DOCUMENT_REFERENCE, xcontext);
                // Make sure the log is stored as plain text
                addressDocument.setSyntax(Syntax.PLAIN_1_0);
                // Only log the IP if it's not already in the list
                List<String> loggedIPs = parseContentByLine(addressDocument.getContent()).stream().map(String::trim)
                    .toList();
                if (!loggedIPs.contains(ip)) {
                    addressDocument.setContent(addressDocument.getContent() + "\n" + ip);
                    saveDocument(addressDocument, "Adding new spammer ip", xcontext);
                }
            } catch (Exception e) {
                throw new AntiSpamException(String.format("Failed to add ip [%s] to containing spam IP addresses[%s]",
                    ip, KEYWORDS_DOCUMENT_REFERENCE), e);
            }
        }
    }

    @Override
    public void disableUser(DocumentReference authorReference) throws AntiSpamException
    {
        try {
            XWikiContext xcontext = getXWikiContext();
            XWikiDocument authorDocument = getDocumentForUpdate(authorReference, xcontext);
            if (!authorDocument.isNew()) {
                BaseObject xwikiUserObject = authorDocument.getXObject(USER_XCLASS_REFERENCE);
                xwikiUserObject.set("active", 0, xcontext);
                saveUserDocument(authorDocument, "Disabling user considered as spammer", xcontext);
            }
        } catch (Exception e) {
            throw new AntiSpamException(String.format("Failed to disable user [%s]", authorReference), e);
        }
    }

    @Override
    public void logDisabledUser(DocumentReference authorReference) throws AntiSpamException
    {
        synchronized (this.disabledUsersLock) {
            try {
                XWikiContext xcontext = getXWikiContext();
                XWikiDocument disabledUsersDocument = getDocumentForUpdate(DISABLED_USERS_DOCUMENT_REFERENCE, xcontext);
                // Make sure the log is stored as plain text
                disabledUsersDocument.setSyntax(Syntax.PLAIN_1_0);
                // Only log the user if he's not already in the list
                List<String> disabledUsers = parseContentByLine(disabledUsersDocument.getContent()).stream()
                    .map(String::trim).toList();
                String authorReferenceAsString = this.entityReferenceSerializer.serialize(authorReference);
                if (!disabledUsers.contains(authorReferenceAsString)) {
                    disabledUsersDocument.setContent(
                        disabledUsersDocument.getContent() + "\n" + authorReferenceAsString);
                    saveDocument(disabledUsersDocument, String.format("Adding user [%s]", authorReference), xcontext);
                }
            } catch (Exception e) {
                throw new AntiSpamException(String.format("Failed to log disabled spam user [%s] to [%s]",
                    authorReference, DISABLED_USERS_DOCUMENT_REFERENCE), e);
            }
        }
    }

    @Override
    public void removeDisabledUsers(Collection<DocumentReference> userReferences) throws AntiSpamException
    {
        synchronized (this.disabledUsersLock) {
            try {
                XWikiContext xcontext = getXWikiContext();
                XWikiDocument disabledUsersDocument = getDocumentForUpdate(DISABLED_USERS_DOCUMENT_REFERENCE, xcontext);
                // Keep the comments and the other users, whatever the way their reference is written.
                List<String> keptLines = new ArrayList<>();
                for (String line : IOUtils.readLines(new StringReader(disabledUsersDocument.getContent()))) {
                    if (StringUtils.isBlank(line) || line.startsWith("#")
                        || !userReferences.contains(this.userDocumentReferenceResolver.resolve(line.trim())))
                    {
                        keptLines.add(line);
                    }
                }
                String content = String.join("\n", keptLines);
                if (!content.equals(disabledUsersDocument.getContent())) {
                    disabledUsersDocument.setContent(content);
                    saveDocument(disabledUsersDocument, String.format("Removing users %s", userReferences), xcontext);
                }
            } catch (Exception e) {
                throw new AntiSpamException(String.format("Failed to remove users %s from [%s]", userReferences,
                    DISABLED_USERS_DOCUMENT_REFERENCE), e);
            }
        }
    }

    @Override
    public boolean iSpamCheckingActive()
    {
        boolean isSpamCheckingActive;
        try {
            BaseObject configObject = getConfigOject();
            if (configObject != null) {
                int active = configObject.getIntValue("active");
                // By default, spam checking is true, unless set to false
                isSpamCheckingActive = active != 0;
            } else {
                // No xobject, we consider it's active
                isSpamCheckingActive = true;
            }
        } catch (Exception e) {
            this.logger.error("Failed to access AntiSpam configuration", e);
            isSpamCheckingActive = true;
        }
        return isSpamCheckingActive;
    }

    @Override
    public int getXFFHeaderIPPosition()
    {
        int position;
        try {
            BaseObject configObject = getConfigOject();
            if (configObject != null) {
                // 0 means last position in the XFF header list
                // 1 means last but one position in the XFF header list
                position = configObject.getIntValue("xffHeaderIPPosition", -1);
            } else {
                position = -1;
            }
        } catch (Exception e) {
            this.logger.error("Failed to get XFF header IP position", e);
            position = -1;
        }
        return position;
    }

    @Override
    public List<String> getExcludes()
    {
        return getDocumentContent(EXCLUDES_DOCUMENT_REFERENCE);
    }

    @Override
    public List<String> getAllowedDomains()
    {
        return getDocumentContent(ALLOWED_DOMAINS_DOCUMENT_REFERENCE);
    }

    @Override
    public boolean isProfileLinkCheckActive()
    {
        return getConfigIntValue("checkProfileLinks", 1) != 0;
    }

    @Override
    public boolean isUntrustedProfileIndexingPrevented()
    {
        return getConfigIntValue("preventUntrustedProfileIndexing", 1) != 0;
    }

    @Override
    public boolean isKeywordWholeWordMatching()
    {
        return getConfigIntValue("matchWholeWords", 1) != 0;
    }

    @Override
    public int getTrustedUserMinimumContributions()
    {
        return getConfigIntValue("trustedUserMinimumContributions", DEFAULT_TRUSTED_USER_MINIMUM_CONTRIBUTIONS);
    }

    /**
     * @param propertyName the name of the configuration xproperty to read
     * @param defaultValue the value to return when the configuration or the xproperty doesn't exist (e.g. when the
     *        configuration page was created by a version of the application that didn't have this xproperty)
     * @return the value of the configuration xproperty
     */
    @Override
    public List<String> getDisabledUsers()
    {
        return getDocumentContent(DISABLED_USERS_DOCUMENT_REFERENCE);
    }

    @Override
    public int getDisabledUserDeletionDelay()
    {
        return getConfigIntValue("disabledUserDeletionDelay", DEFAULT_DISABLED_USER_DELETION_DELAY);
    }

    @Override
    public int getInactiveUserDeletionDelay()
    {
        return getConfigIntValue("inactiveUserDeletionDelay", DEFAULT_INACTIVE_USER_DELETION_DELAY);
    }

    @Override
    public List<String> getScanNotificationEmails()
    {
        String propertyName = "scanNotificationEmails";
        String value;
        try {
            BaseObject configObject = getConfigOject();
            value = configObject == null ? null : configObject.getStringValue(propertyName);
        } catch (Exception e) {
            this.logger.error("Failed to get the AntiSpam configuration property [{}]", propertyName, e);
            value = null;
        }
        return Arrays.asList(StringUtils.split(StringUtils.defaultString(value), ", \t\n"));
    }

    private int getConfigIntValue(String propertyName, int defaultValue)
    {
        int value;
        try {
            BaseObject configObject = getConfigOject();
            value = configObject == null ? defaultValue : configObject.getIntValue(propertyName, defaultValue);
        } catch (Exception e) {
            this.logger.error("Failed to get the AntiSpam configuration property [{}]", propertyName, e);
            value = defaultValue;
        }
        return value;
    }

    @Override
    public List<String> getKnownUsers()
    {
        return getDocumentContent(KNOWN_USER_REFERENCES);
    }

    @Override
    public List<String> getKnownGroups()
    {
        return getDocumentContent(KNOWN_GROUP_REFERENCES);
    }

    private List<String> getDocumentContent(DocumentReference reference)
    {
        List<String> result;
        try {
            XWikiContext xcontext = getXWikiContext();
            XWikiDocument document = getDocument(reference, xcontext);
            // The lines are references, IP addresses or domains, whose surrounding whitespace is never meaningful,
            // e.g. the indentation of the examples of the page once their # is removed. The keywords are regular
            // expressions, parsed elsewhere without being trimmed.
            result = parseContentByLine(document.getContent()).stream().map(String::trim)
                .filter(line -> !line.startsWith("#")).toList();
        } catch (Exception e) {
            this.logger.warn("Failed to get document [{}]. Root reason: [{}]", reference,
                ExceptionUtils.getRootCauseMessage(e));
            result = Collections.emptyList();
        }
        return result;
    }

    private BaseObject getConfigOject() throws Exception
    {
        XWikiContext xcontext = getXWikiContext();
        XWikiDocument configDocument = getDocument(CONFIG_DOCUMENT_REFERENCE, xcontext);
        return configDocument.getXObject(CONFIG_XCLASS_REFERENCE);
    }

    private XWikiDocument getDocument(EntityReference reference, XWikiContext xcontext) throws Exception
    {
        XWiki xwiki = xcontext.getWiki();
        return xwiki.getDocument(reference, xcontext);
    }

    /**
     * The documents returned by {@link XWiki#getDocument(EntityReference, XWikiContext)} are shared through the
     * document cache: a document to modify must be cloned, so that the other threads don't see the modifications
     * before they're saved (or at all if the save fails).
     */
    private XWikiDocument getDocumentForUpdate(EntityReference reference, XWikiContext xcontext) throws Exception
    {
        return getDocument(reference, xcontext).clone();
    }

    private XWikiContext getXWikiContext()
    {
        return this.contextProvider.get();
    }

    private XWiki getXWiki(XWikiContext xcontext)
    {
        return xcontext.getWiki();
    }

    private List<String> parseContentByLine(String content)
    {
        List<String> result = new ArrayList<>();
        for (String line : IOUtils.readLines(new StringReader(content))) {
            if (!StringUtils.isBlank(line) && !line.startsWith("#")) {
                result.add(line);
            }
        }
        return result;
    }

    private void saveUserDocument(XWikiDocument document, String message, XWikiContext xcontext)
        throws XWikiException
    {
        // Display the superadmin user as the author of this change in the history, but keep the effective metadata
        // author and the content author unchanged: the user profile contains xobjects that have been added by other
        // users (usually the user itself), and the authors used to compute the rights of these xobjects must not
        // change because an xproperty of the user xobject has been modified.
        document.getAuthors().setOriginalMetadataAuthor(SuperAdminUserReference.INSTANCE);
        getXWiki(xcontext).saveDocument(document, message, true, xcontext);
    }

    private void saveDocument(XWikiDocument document, String message, XWikiContext xcontext) throws XWikiException
    {
        // Set the author to be superadmin, so that the update is done with that user and not with the last
        // author of the document.
        // Notes:
        // - We're setting the effective metadata author so that the change is done with the superadmin user,
        //   and it's used to compute rights.
        // - We're setting the original metadata author so that we display the superadmin user in UIs
        // - We don't need to change the content author since when the content is changed, the content author is
        //   updated automatically.
        document.getAuthors().setEffectiveMetadataAuthor(SuperAdminUserReference.INSTANCE);
        document.getAuthors().setOriginalMetadataAuthor(SuperAdminUserReference.INSTANCE);
        getXWiki(xcontext).saveDocument(document, message, true, xcontext);
    }
}
