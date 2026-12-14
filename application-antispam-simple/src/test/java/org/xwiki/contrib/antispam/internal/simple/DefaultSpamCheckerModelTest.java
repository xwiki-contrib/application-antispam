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

import java.util.List;
import java.util.Arrays;

import javax.inject.Named;
import javax.inject.Provider;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.model.document.DocumentAuthors;
import org.xwiki.model.internal.document.DefaultDocumentAuthors;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.DocumentReferenceResolver;
import org.xwiki.model.reference.EntityReference;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;
import org.xwiki.user.SuperAdminUserReference;
import org.xwiki.user.UserReference;

import com.xpn.xwiki.XWiki;
import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link DefaultSpamCheckerModel}.
 *
 * @version $Id$
 */
@ComponentTest
class DefaultSpamCheckerModelTest
{
    @InjectMockComponents
    private DefaultSpamCheckerModel model;

    @MockComponent
    private Provider<XWikiContext> contextProvider;

    @MockComponent
    @Named("user")
    private DocumentReferenceResolver<String> userDocumentReferenceResolver;

    private XWikiContext xcontext;

    private XWiki xwiki;

    @BeforeEach
    void setUp()
    {
        this.xcontext = mock(XWikiContext.class);
        this.xwiki = mock(XWiki.class);
        when(this.contextProvider.get()).thenReturn(this.xcontext);
        when(this.xcontext.getWiki()).thenReturn(this.xwiki);
    }

    @Test
    void disableUserKeepsTheAuthorsUsedForRights() throws Exception
    {
        DocumentReference userReference = new DocumentReference("xwiki", "XWiki", "User");
        UserReference userUserReference = mock(UserReference.class);
        UserReference contentAuthorReference = mock(UserReference.class);

        XWikiDocument userDocument = mock(XWikiDocument.class);
        DocumentAuthors authors = new DefaultDocumentAuthors(userDocument);
        authors.setEffectiveMetadataAuthor(userUserReference);
        authors.setOriginalMetadataAuthor(userUserReference);
        authors.setContentAuthor(contentAuthorReference);
        when(userDocument.getAuthors()).thenReturn(authors);
        BaseObject userObject = mock(BaseObject.class);
        when(userDocument.getXObject(any(EntityReference.class))).thenReturn(userObject);
        when(this.xwiki.getDocument((EntityReference) userReference, this.xcontext)).thenReturn(userDocument);

        this.model.disableUser(userReference);

        verify(userObject).set("active", 0, this.xcontext);
        verify(this.xwiki).saveDocument(userDocument, "Disabling user considered as spammer", true, this.xcontext);
        assertEquals(userUserReference, authors.getEffectiveMetadataAuthor());
        assertEquals(contentAuthorReference, authors.getContentAuthor());
        assertEquals(SuperAdminUserReference.INSTANCE, authors.getOriginalMetadataAuthor());
    }

    @Test
    void removeDisabledUsers() throws Exception
    {
        DocumentReference spammer1 = new DocumentReference("xwiki", "XWiki", "Spammer1");
        DocumentReference spammer2 = new DocumentReference("xwiki", "XWiki", "Spammer2");
        when(this.userDocumentReferenceResolver.resolve("xwiki:XWiki.Spammer1")).thenReturn(spammer1);
        when(this.userDocumentReferenceResolver.resolve("XWiki.Spammer2")).thenReturn(spammer2);
        when(this.userDocumentReferenceResolver.resolve("xwiki:XWiki.Other"))
            .thenReturn(new DocumentReference("xwiki", "XWiki", "Other"));
        XWikiDocument document = mock(XWikiDocument.class);
        when(document.getContent()).thenReturn("""
            # Disabled users
            xwiki:XWiki.Spammer1

            XWiki.Spammer2\s
            xwiki:XWiki.Other""");
        when(document.getAuthors()).thenReturn(new DefaultDocumentAuthors(document));
        when(this.xwiki.getDocument((EntityReference) new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "DisabledUsers"),
            this.xcontext)).thenReturn(document);

        this.model.removeDisabledUsers(Arrays.asList(spammer1, spammer2));

        // The comments and the other users are kept, whatever the way the references are written.
        verify(document).setContent("# Disabled users\n\nxwiki:XWiki.Other");
        verify(this.xwiki).saveDocument(document,
            "Removing users [xwiki:XWiki.Spammer1, xwiki:XWiki.Spammer2]", true, this.xcontext);
    }

    @Test
    void parseKeywords()
    {
        assertEquals(Arrays.asList("casino", "hot(line)?"),
            this.model.parseKeywords("# Spam keywords\n\ncasino\n  \nhot(line)?\n"));
    }

    @Test
    void getScanNotificationEmails() throws Exception
    {
        XWikiDocument configDocument = mock(XWikiDocument.class);
        BaseObject configObject = new BaseObject();
        configObject.setStringValue("scanNotificationEmails",
            " admin@example.org,  spam@example.org other@example.org ");
        when(configDocument.getXObject(new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "AntiSpamConfigClass")))
            .thenReturn(configObject);
        when(this.xwiki.getDocument((EntityReference) new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "AntiSpamConfig"),
            this.xcontext)).thenReturn(configDocument);

        assertEquals(Arrays.asList("admin@example.org", "spam@example.org", "other@example.org"),
            this.model.getScanNotificationEmails());

        configObject.setStringValue("scanNotificationEmails", "");
        assertEquals(Arrays.asList(), this.model.getScanNotificationEmails());
    }

    @Test
    void getUserDeletionDelays() throws Exception
    {
        XWikiDocument configDocument = mock(XWikiDocument.class);
        BaseObject configObject = new BaseObject();
        when(configDocument.getXObject(new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "AntiSpamConfigClass")))
            .thenReturn(configObject);
        when(this.xwiki.getDocument((EntityReference) new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "AntiSpamConfig"),
            this.xcontext)).thenReturn(configDocument);

        // The spammers are deleted after 30 days when the configuration doesn't say otherwise (e.g. after an upgrade).
        assertEquals(30, this.model.getDisabledUserDeletionDelay());

        configObject.setIntValue("disabledUserDeletionDelay", 0);
        assertEquals(0, this.model.getDisabledUserDeletionDelay());
        // Inactive users are never deleted when the configuration doesn't say otherwise.
        assertEquals(0, this.model.getInactiveUserDeletionDelay());
        configObject.setIntValue("inactiveUserDeletionDelay", 365);
        assertEquals(365, this.model.getInactiveUserDeletionDelay());
    }
}
