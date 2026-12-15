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

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import javax.inject.Named;
import javax.inject.Provider;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.model.document.DocumentAuthors;
import org.xwiki.model.internal.document.DefaultDocumentAuthors;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.DocumentReferenceResolver;
import org.xwiki.model.reference.EntityReference;
import org.xwiki.model.reference.EntityReferenceSerializer;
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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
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
    /**
     * An update of an AntiSpam page.
     */
    @FunctionalInterface
    private interface Update
    {
        void execute() throws Exception;
    }

    @InjectMockComponents
    private DefaultSpamCheckerModel model;

    @MockComponent
    private Provider<XWikiContext> contextProvider;

    @MockComponent
    @Named("user")
    private DocumentReferenceResolver<String> userDocumentReferenceResolver;

    @MockComponent
    private EntityReferenceSerializer<String> entityReferenceSerializer;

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
        XWikiDocument cachedUserDocument = mock(XWikiDocument.class);
        when(cachedUserDocument.clone()).thenReturn(userDocument);
        when(this.xwiki.getDocument((EntityReference) userReference, this.xcontext)).thenReturn(cachedUserDocument);

        this.model.disableUser(userReference);

        // The cached document, shared with the other threads, is not modified: its clone is.
        verify(cachedUserDocument, never()).getXObject(any(EntityReference.class));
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
        XWikiDocument cachedDocument = mock(XWikiDocument.class);
        XWikiDocument document = mock(XWikiDocument.class);
        when(document.getContent()).thenReturn("""
            # Disabled users
            xwiki:XWiki.Spammer1

            XWiki.Spammer2\s
            xwiki:XWiki.Other""");
        when(document.getAuthors()).thenReturn(new DefaultDocumentAuthors(document));
        when(this.xwiki.getDocument((EntityReference) new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "DisabledUsers"),
            this.xcontext)).thenReturn(cachedDocument);
        when(cachedDocument.clone()).thenReturn(document);

        this.model.removeDisabledUsers(Arrays.asList(spammer1, spammer2));

        // The cached document, shared with the other threads, is not modified: its clone is.
        verify(cachedDocument, never()).setContent(anyString());

        // The comments and the other users are kept, whatever the way the references are written.
        verify(document).setContent("# Disabled users\n\nxwiki:XWiki.Other");
        verify(this.xwiki).saveDocument(document,
            "Removing users [xwiki:XWiki.Spammer1, xwiki:XWiki.Spammer2]", true, this.xcontext);
    }

    @Test
    void logSpamAddress() throws Exception
    {
        XWikiDocument cachedDocument = mock(XWikiDocument.class);
        XWikiDocument document = mock(XWikiDocument.class);
        when(cachedDocument.clone()).thenReturn(document);
        when(document.getContent()).thenReturn("10.0.0.1");
        when(document.getAuthors()).thenReturn(new DefaultDocumentAuthors(document));
        when(this.xwiki.getDocument((EntityReference) new DocumentReference("xwiki", List.of("AntiSpam", "Code"),
            "IPAddresses"), this.xcontext)).thenReturn(cachedDocument);

        this.model.logSpamAddress("10.0.0.2");

        // The cached document, shared with the other threads, is not modified: its clone is.
        verify(cachedDocument, never()).setContent(anyString());
        verify(document).setContent("10.0.0.1\n10.0.0.2");
        verify(this.xwiki).saveDocument(document, "Adding new spammer ip", true, this.xcontext);
    }

    @Test
    void logDisabledUser() throws Exception
    {
        DocumentReference spammer = new DocumentReference("xwiki", "XWiki", "Spammer");
        XWikiDocument cachedDocument = mock(XWikiDocument.class);
        XWikiDocument document = mock(XWikiDocument.class);
        when(cachedDocument.clone()).thenReturn(document);
        when(document.getContent()).thenReturn("xwiki:XWiki.Other");
        when(document.getAuthors()).thenReturn(new DefaultDocumentAuthors(document));
        when(this.xwiki.getDocument((EntityReference) new DocumentReference("xwiki", List.of("AntiSpam", "Code"),
            "DisabledUsers"), this.xcontext)).thenReturn(cachedDocument);

        when(this.entityReferenceSerializer.serialize(spammer)).thenReturn("xwiki:XWiki.Spammer");

        this.model.logDisabledUser(spammer);

        // The cached document, shared with the other threads, is not modified: its clone is.
        verify(cachedDocument, never()).setContent(anyString());
        verify(document).setContent("xwiki:XWiki.Other\nxwiki:XWiki.Spammer");
        verify(this.xwiki).saveDocument(document, "Adding user [xwiki:XWiki.Spammer]", true, this.xcontext);
    }

    @Test
    void logSpamAddressAndDisabledUserAlreadyListedWithSpaces() throws Exception
    {
        XWikiDocument addresses = mock(XWikiDocument.class);
        when(addresses.clone()).thenReturn(addresses);
        when(addresses.getAuthors()).thenReturn(new DefaultDocumentAuthors(addresses));
        when(addresses.getContent()).thenReturn("  10.0.0.1 ");
        when(this.xwiki.getDocument((EntityReference) new DocumentReference("xwiki", List.of("AntiSpam", "Code"),
            "IPAddresses"), this.xcontext)).thenReturn(addresses);
        DocumentReference spammer = new DocumentReference("xwiki", "XWiki", "Spammer");
        XWikiDocument disabledUsers = mock(XWikiDocument.class);
        when(disabledUsers.clone()).thenReturn(disabledUsers);
        when(disabledUsers.getAuthors()).thenReturn(new DefaultDocumentAuthors(disabledUsers));
        when(disabledUsers.getContent()).thenReturn("\txwiki:XWiki.Spammer");
        when(this.xwiki.getDocument((EntityReference) new DocumentReference("xwiki", List.of("AntiSpam", "Code"),
            "DisabledUsers"), this.xcontext)).thenReturn(disabledUsers);
        when(this.entityReferenceSerializer.serialize(spammer)).thenReturn("xwiki:XWiki.Spammer");

        this.model.logSpamAddress("10.0.0.1");
        this.model.logDisabledUser(spammer);

        verify(addresses, never()).setContent(anyString());
        verify(disabledUsers, never()).setContent(anyString());
    }

    @Test
    void logSpamAddressAtTheSameTime() throws Exception
    {
        String content = updateAtTheSameTime("IPAddresses", () -> this.model.logSpamAddress("10.0.0.1"),
            () -> this.model.logSpamAddress("10.0.0.2"));

        assertEquals("# Banned\n10.0.0.1\n10.0.0.2", content);
    }

    @Test
    void logDisabledUserAtTheSameTime() throws Exception
    {
        DocumentReference spammer1 = new DocumentReference("xwiki", "XWiki", "Spammer1");
        DocumentReference spammer2 = new DocumentReference("xwiki", "XWiki", "Spammer2");
        when(this.entityReferenceSerializer.serialize(spammer1)).thenReturn("xwiki:XWiki.Spammer1");
        when(this.entityReferenceSerializer.serialize(spammer2)).thenReturn("xwiki:XWiki.Spammer2");

        String content = updateAtTheSameTime("DisabledUsers", () -> this.model.logDisabledUser(spammer1),
            () -> this.model.logDisabledUser(spammer2));

        assertEquals("# Banned\nxwiki:XWiki.Spammer1\nxwiki:XWiki.Spammer2", content);
    }

    /**
     * Run the second update while the first one is saving the page, and return the content saved last. The first
     * save waits until the second update has either read the page or is waiting for the first one to finish.
     */
    private String updateAtTheSameTime(String pageName, Update firstUpdate, Update secondUpdate)
        throws Exception
    {
        AtomicReference<String> savedContent = new AtomicReference<>("# Banned");
        Map<XWikiDocument, String> newContents = new ConcurrentHashMap<>();
        AtomicInteger reads = new AtomicInteger();
        when(this.xwiki.getDocument((EntityReference) new DocumentReference("xwiki", List.of("AntiSpam", "Code"),
            pageName), this.xcontext)).then(invocation -> {
                reads.incrementAndGet();
                String content = savedContent.get();
                XWikiDocument document = mock(XWikiDocument.class);
                when(document.getContent()).thenReturn(content);
                when(document.getAuthors()).thenReturn(new DefaultDocumentAuthors(document));
                doAnswer(setContent -> newContents.put(document, setContent.getArgument(0))).when(document)
                    .setContent(anyString());
                XWikiDocument cachedDocument = mock(XWikiDocument.class);
                when(cachedDocument.clone()).thenReturn(document);
                return cachedDocument;
            });
        AtomicReference<Exception> secondError = new AtomicReference<>();
        Thread secondThread = new Thread(() -> {
            try {
                secondUpdate.execute();
            } catch (Exception e) {
                secondError.set(e);
            }
        });
        doAnswer(invocation -> {
            XWikiDocument document = invocation.getArgument(0);
            if (Thread.currentThread() != secondThread) {
                secondThread.start();
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
                while (reads.get() < 2 && !isWaiting(secondThread)) {
                    if (System.nanoTime() > deadline) {
                        fail("The second update neither read the page nor waited for the first one");
                    }
                    Thread.onSpinWait();
                }
            }
            savedContent.set(newContents.get(document));
            return null;
        }).when(this.xwiki).saveDocument(any(XWikiDocument.class), anyString(), eq(true), eq(this.xcontext));

        firstUpdate.execute();
        secondThread.join(10000);

        assertFalse(secondThread.isAlive());
        if (secondError.get() != null) {
            throw secondError.get();
        }
        assertEquals(2, reads.get());
        return savedContent.get();
    }

    private boolean isWaiting(Thread thread)
    {
        Thread.State state = thread.getState();
        return state == Thread.State.BLOCKED || state == Thread.State.WAITING || state == Thread.State.TIMED_WAITING
            || state == Thread.State.TERMINATED;
    }

    @Test
    void getExcludesTrimsTheLines() throws Exception
    {
        XWikiDocument document = mock(XWikiDocument.class);
        // The indented examples of the page, once their # is removed, and an indented comment.
        when(document.getContent()).thenReturn("""
            # Excluded pages
            #   xwiki:Sandbox
               xwiki:Sandbox
            xwiki:Main.Test* \t
               # comment
            """);
        when(this.xwiki.getDocument((EntityReference) new DocumentReference("xwiki", List.of("AntiSpam", "Code"),
            "Excludes"), this.xcontext)).thenReturn(document);

        assertEquals(List.of("xwiki:Sandbox", "xwiki:Main.Test*"), this.model.getExcludes());
    }

    @Test
    void parseKeywords()
    {
        assertEquals(Arrays.asList("casino", "hot(line)?"),
            this.model.parseKeywords("# Spam keywords\n\ncasino\n  \nhot(line)?\n"));
        // The spaces of a regular expression are meaningful.
        assertEquals(List.of(" cheap watches"), this.model.parseKeywords(" cheap watches"));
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
