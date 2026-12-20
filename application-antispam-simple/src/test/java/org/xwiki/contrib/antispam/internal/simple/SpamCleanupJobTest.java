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
import java.util.Arrays;
import java.util.List;

import javax.inject.Provider;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.xwiki.contrib.antispam.SpamCheckerProtectionManager;
import org.xwiki.contrib.antispam.SpamCleaner;
import org.xwiki.contrib.antispam.internal.SpamCleanupRequest;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.test.LogLevel;
import org.xwiki.test.junit5.LogCaptureExtension;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import com.xpn.xwiki.XWiki;
import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.doc.XWikiDocument;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link SpamCleanupJob}.
 *
 * @version $Id$
 */
@ComponentTest
class SpamCleanupJobTest
{
    private static final DocumentReference SPAMMER_REFERENCE = new DocumentReference("xwiki", "XWiki", "Spammer");

    private static final DocumentReference USER_REFERENCE = new DocumentReference("xwiki", "XWiki", "User");

    @RegisterExtension
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.INFO);

    @InjectMockComponents
    private SpamCleanupJob job;

    @MockComponent
    private SpamCheckerModel model;

    @MockComponent
    private SpamCheckerProtectionManager protectionManager;

    @MockComponent
    private SpamCleaner cleaner;

    @MockComponent
    private Provider<XWikiContext> contextProvider;

    private XWikiContext xcontext;

    private XWiki xwiki;

    private XWikiDocument spammerDocument;

    @BeforeEach
    void setUp() throws Exception
    {
        this.xcontext = mock(XWikiContext.class);
        this.xwiki = mock(XWiki.class);
        when(this.contextProvider.get()).thenReturn(this.xcontext);
        when(this.xcontext.getWiki()).thenReturn(this.xwiki);
        when(this.xcontext.getMainXWiki()).thenReturn("xwiki");
        when(this.model.getDisabledUserDeletionDelay()).thenReturn(30);
        when(this.cleaner.getDisabledSpammers(30)).thenReturn(List.of(SPAMMER_REFERENCE));

        this.spammerDocument = mock(XWikiDocument.class);
        when(this.xwiki.getDocument(SPAMMER_REFERENCE, this.xcontext)).thenReturn(this.spammerDocument);
    }

    @Test
    void cleanUpPurgesTheSpammersWhoOnlyChangedTheirProfile() throws Exception
    {
        when(this.cleaner.purgeAuthor(SPAMMER_REFERENCE)).thenReturn(true);

        runCleanup();

        // Purged for good (profile history and events included), not moved to the recycle bin.
        verify(this.cleaner).purgeAuthor(SPAMMER_REFERENCE);
        verify(this.xwiki, never()).deleteAllDocuments(any(), anyBoolean(), any());
        assertLogs("Found [1] users disabled as spammers more than [30] days ago.",
            "User [xwiki:XWiki.Spammer] has been deleted, with their profile history and their events.");
    }

    @Test
    void cleanUpKeepsTheSpammersWhoChangedOtherPages() throws Exception
    {
        // Their changes may not be spam (e.g. a keyword too broad), and a purge cannot be undone: an admin has to
        // check their changes first.
        when(this.cleaner.hasContributedOutsideProfile(SPAMMER_REFERENCE)).thenReturn(true);

        runCleanup();

        verify(this.cleaner, never()).purgeAuthor(any());
        verify(this.xwiki, never()).deleteAllDocuments(any(), anyBoolean(), any());
        assertLogs("Found [1] users disabled as spammers more than [30] days ago.",
            "User [xwiki:XWiki.Spammer] is kept since they've changed other pages than their profile: delete them "
                + "with their changes from the \"Find a user's changes\" tab of the AntiSpam home page.");
    }

    @Test
    void cleanUpDoesNotDeleteProtectedUsers() throws Exception
    {
        when(this.model.getDisabledUserDeletionDelay()).thenReturn(0);
        when(this.model.getInactiveUserDeletionDelay()).thenReturn(60);
        when(this.cleaner.getInactiveAuthors(60, false, 1000)).thenReturn(List.of(USER_REFERENCE));
        when(this.protectionManager.isProtectedUser(USER_REFERENCE, null)).thenReturn(true);

        runCleanup();

        verify(this.xwiki, never()).deleteAllDocuments(any(), anyBoolean(), any());
        assertLogs("Found [1] users who haven't contributed for more than [60] days.",
            "Filtering out user [xwiki:XWiki.User] since it's a protected user.", "Starting removal of [0] users...");
    }

    @Test
    void cleanUpWhenDisabledSpammersAreNotDeleted() throws Exception
    {
        when(this.model.getDisabledUserDeletionDelay()).thenReturn(0);

        runCleanup();

        verify(this.cleaner, never()).getDisabledSpammers(anyInt());
        verify(this.xwiki, never()).deleteAllDocuments(any(), anyBoolean(), any());
        assertLogs("No user to delete.");
    }

    @Test
    void cleanUpDeletesTheInactiveUsers() throws Exception
    {
        when(this.model.getInactiveUserDeletionDelay()).thenReturn(60);
        when(this.cleaner.purgeAuthor(SPAMMER_REFERENCE)).thenReturn(true);
        XWikiDocument inactiveDocument = mock(XWikiDocument.class);
        when(this.xwiki.getDocument(USER_REFERENCE, this.xcontext)).thenReturn(inactiveDocument);
        // A spammer who hasn't contributed is purged as spammer, and the users with an avatar are kept.
        when(this.cleaner.getInactiveAuthors(60, false, 1000)).thenReturn(List.of(USER_REFERENCE, SPAMMER_REFERENCE));

        runCleanup();

        verify(this.cleaner).purgeAuthor(SPAMMER_REFERENCE);
        verify(this.xwiki, never()).deleteAllDocuments(this.spammerDocument, true, this.xcontext);
        verify(this.xwiki).deleteAllDocuments(inactiveDocument, true, this.xcontext);
        // The users deleted are removed from the list of the users disabled as spammers.
        verify(this.model).removeDisabledUsers(List.of(USER_REFERENCE));
        assertLogs("Found [1] users disabled as spammers more than [30] days ago.",
            "User [xwiki:XWiki.Spammer] has been deleted, with their profile history and their events.",
            "Found [2] users who haven't contributed for more than [60] days.", "Starting removal of [1] users...",
            "User [xwiki:XWiki.User] is being removed...", "User [xwiki:XWiki.User] has been removed.");
    }

    @Test
    void cleanUpOnlyDeletesTheUsersListedAsInactive() throws Exception
    {
        // The "Find Inactive Users" page lists the users inactive for more than 30 days: a shorter delay doesn't delete
        // users that it doesn't list.
        when(this.model.getDisabledUserDeletionDelay()).thenReturn(0);
        when(this.model.getInactiveUserDeletionDelay()).thenReturn(1);

        runCleanup();

        verify(this.cleaner).getInactiveAuthors(30, false, 1000);
        assertLogs("Found [0] users who haven't contributed for more than [30] days.", "No user to delete.");
    }

    private void runCleanup()
    {
        this.job.initialize(new SpamCleanupRequest());
        this.job.run();
    }

    /**
     * Assert the messages logged by the cleanup, between the ones of the job framework.
     */
    private void assertLogs(String... messages)
    {
        List<String> expected = new ArrayList<>();
        expected.add("Starting job of type [antispamCleanup] with identifier [[antispamCleanup]]");
        expected.addAll(Arrays.asList(messages));
        expected.add("Finished job of type [antispamCleanup] with identifier [[antispamCleanup]]");
        List<String> actual = new ArrayList<>();
        for (int i = 0; i < this.logCapture.size(); i++) {
            actual.add(this.logCapture.getMessage(i));
        }
        assertEquals(expected, actual);
    }
}
