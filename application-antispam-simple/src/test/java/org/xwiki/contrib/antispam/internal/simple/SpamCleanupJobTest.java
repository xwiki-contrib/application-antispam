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
import java.util.Date;
import java.util.List;

import javax.inject.Named;
import javax.inject.Provider;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.mockito.ArgumentCaptor;
import org.xwiki.contrib.antispam.SpamCheckerProtectionManager;
import org.xwiki.contrib.antispam.SpamCleaner;
import org.xwiki.contrib.antispam.internal.SpamCleanupRequest;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.DocumentReferenceResolver;
import org.xwiki.query.Query;
import org.xwiki.query.QueryManager;
import org.xwiki.test.LogLevel;
import org.xwiki.test.junit5.LogCaptureExtension;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import com.xpn.xwiki.XWiki;
import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.doc.XWikiDocument;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link SpamCleanupJob}.
 *
 * @version $Id$
 */
@ComponentTest
class SpamCleanupJobTest
{
    private static final long DAY = 24L * 60 * 60 * 1000;

    private static final DocumentReference SPAMMER_REFERENCE = new DocumentReference("xwiki", "XWiki", "Spammer");

    private static final DocumentReference USER_REFERENCE = new DocumentReference("xwiki", "XWiki", "User");

    @RegisterExtension
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.INFO);

    @InjectMockComponents
    private SpamCleanupJob job;

    @MockComponent
    private SpamCheckerModel model;

    @MockComponent
    private QueryManager queryManager;

    @MockComponent
    @Named("user")
    private DocumentReferenceResolver<String> userReferenceResolver;

    @MockComponent
    private SpamCheckerProtectionManager protectionManager;

    @MockComponent
    private SpamCleaner cleaner;

    @MockComponent
    private Provider<XWikiContext> contextProvider;

    private XWikiContext xcontext;

    private XWiki xwiki;

    private Query query;

    private XWikiDocument spammerDocument;

    @BeforeEach
    void setUp() throws Exception
    {
        this.xcontext = mock(XWikiContext.class);
        this.xwiki = mock(XWiki.class);
        when(this.contextProvider.get()).thenReturn(this.xcontext);
        when(this.xcontext.getWiki()).thenReturn(this.xwiki);
        when(this.xcontext.getMainXWiki()).thenReturn("xwiki");

        this.query = mock(Query.class);
        when(this.queryManager.createQuery(any(), eq(Query.XWQL))).thenReturn(this.query);
        when(this.userReferenceResolver.resolve("xwiki:XWiki.Spammer")).thenReturn(SPAMMER_REFERENCE);
        when(this.userReferenceResolver.resolve("XWiki.Spammer")).thenReturn(SPAMMER_REFERENCE);
        when(this.userReferenceResolver.resolve("XWiki.User")).thenReturn(USER_REFERENCE);
        when(this.model.getDisabledUsers()).thenReturn(List.of("xwiki:XWiki.Spammer"));
        when(this.model.getDisabledUserDeletionDelay()).thenReturn(30);

        this.spammerDocument = mock(XWikiDocument.class);
        when(this.xwiki.getDocument(SPAMMER_REFERENCE, this.xcontext)).thenReturn(this.spammerDocument);
    }

    @Test
    void cleanUpDeletesTheSpammersDisabledForLongerThanConfigured() throws Exception
    {
        // A user disabled by an admin, i.e. not listed as spammer, is not deleted.
        when(this.query.execute()).thenReturn(List.of("XWiki.Spammer", "XWiki.User"));
        long before = System.currentTimeMillis();

        runCleanup();

        ArgumentCaptor<Date> dateCaptor = ArgumentCaptor.forClass(Date.class);
        verify(this.query).bindValue(eq("date"), dateCaptor.capture());
        long date = dateCaptor.getValue().getTime();
        assertTrue(date >= before - 30 * DAY && date <= System.currentTimeMillis() - 30 * DAY,
            dateCaptor.getValue().toString());
        verify(this.query).setWiki("xwiki");
        // The spammer is moved to the recycle bin, so that it can be restored.
        verify(this.xwiki).deleteAllDocuments(this.spammerDocument, true, this.xcontext);
        verify(this.xwiki, never()).getDocument(USER_REFERENCE, this.xcontext);
        assertLogs("Found [1] users disabled as spammers more than [30] days ago.",
            "Starting removal of [1] users...", "User [xwiki:XWiki.Spammer] is being removed...",
            "User [xwiki:XWiki.Spammer] has been removed.");
    }

    @Test
    void cleanUpDoesNotDeleteProtectedUsers() throws Exception
    {
        when(this.query.execute()).thenReturn(List.of("XWiki.Spammer"));
        when(this.protectionManager.isProtectedUser(SPAMMER_REFERENCE, null)).thenReturn(true);

        runCleanup();

        verify(this.xwiki, never()).deleteAllDocuments(any(), anyBoolean(), any());
        assertLogs("Found [1] users disabled as spammers more than [30] days ago.",
            "Filtering out user [xwiki:XWiki.Spammer] since it's a protected user.",
            "Starting removal of [0] users...");
    }

    @Test
    void cleanUpWhenDisabledSpammersAreNotDeleted() throws Exception
    {
        when(this.model.getDisabledUserDeletionDelay()).thenReturn(0);

        runCleanup();

        verifyNoInteractions(this.queryManager);
        verify(this.xwiki, never()).deleteAllDocuments(any(), anyBoolean(), any());
        assertLogs("No user to delete.");
    }

    @Test
    void cleanUpDeletesTheInactiveUsers() throws Exception
    {
        when(this.query.execute()).thenReturn(List.of("XWiki.Spammer"));
        when(this.model.getInactiveUserDeletionDelay()).thenReturn(60);
        XWikiDocument inactiveDocument = mock(XWikiDocument.class);
        when(this.xwiki.getDocument(USER_REFERENCE, this.xcontext)).thenReturn(inactiveDocument);
        // A spammer who hasn't contributed is deleted once, and the users with an avatar are kept.
        when(this.cleaner.getInactiveAuthors(60, false, 1000)).thenReturn(List.of(USER_REFERENCE, SPAMMER_REFERENCE));

        runCleanup();

        verify(this.xwiki).deleteAllDocuments(this.spammerDocument, true, this.xcontext);
        verify(this.xwiki).deleteAllDocuments(inactiveDocument, true, this.xcontext);
        assertLogs("Found [1] users disabled as spammers more than [30] days ago.",
            "Found [2] users who haven't contributed for more than [60] days.", "Starting removal of [2] users...",
            "User [xwiki:XWiki.Spammer] is being removed...", "User [xwiki:XWiki.Spammer] has been removed.",
            "User [xwiki:XWiki.User] is being removed...", "User [xwiki:XWiki.User] has been removed.");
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
