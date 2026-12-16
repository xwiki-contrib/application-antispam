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
package org.xwiki.contrib.antispam.script;

import java.io.Reader;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;

import javax.inject.Provider;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.xwiki.component.manager.ComponentManager;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.contrib.antispam.AuthorChanges;
import org.xwiki.contrib.antispam.KeywordMatch;
import org.xwiki.contrib.antispam.SpamChecker;
import org.xwiki.contrib.antispam.SpamCheckerProtectionManager;
import org.xwiki.contrib.antispam.SpamCheckerResult;
import org.xwiki.contrib.antispam.SpamCleaner;
import org.xwiki.contrib.antispam.SpamLog;
import org.xwiki.contrib.antispam.SpamLogEntry;
import org.xwiki.contrib.antispam.UserTrustManager;
import org.xwiki.contrib.antispam.internal.DeleteAuthorsJob;
import org.xwiki.contrib.antispam.internal.PurgeAuthorsRequest;
import org.xwiki.contrib.antispam.internal.SpamCleanupRequest;
import org.xwiki.contrib.antispam.internal.SpamScanJobStatus;
import org.xwiki.contrib.antispam.internal.SpamScanRequest;
import org.xwiki.eventstream.EventSearchResult;
import org.xwiki.eventstream.EventStore;
import org.xwiki.eventstream.query.SimpleEventQuery;
import org.xwiki.job.Job;
import org.xwiki.job.JobExecutor;
import org.xwiki.job.JobStatusStore;
import org.xwiki.job.event.status.JobStatus;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.security.authorization.ContextualAuthorizationManager;
import org.xwiki.security.authorization.Right;
import org.xwiki.test.annotation.BeforeComponent;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectComponentManager;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;
import org.xwiki.test.mockito.MockitoComponentManager;

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.api.Document;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link AntiSpamScriptService}.
 *
 * @version $Id$
 */
@ComponentTest
class AntiSpamScriptServiceTest
{
    private static final DocumentReference USER_REFERENCE = new DocumentReference("xwiki", "XWiki", "User");

    private static final DocumentReference DOCUMENT_REFERENCE = new DocumentReference("xwiki", "Space", "Page");

    @InjectMockComponents
    private AntiSpamScriptService scriptService;

    @InjectComponentManager
    private MockitoComponentManager componentManager;

    @MockComponent
    private ContextualAuthorizationManager authorizationManager;

    @MockComponent
    private SpamCleaner cleaner;

    @MockComponent
    private JobExecutor jobExecutor;

    @MockComponent
    private SpamCheckerProtectionManager protectionManager;

    @MockComponent
    private SpamLog spamLog;

    @MockComponent
    private JobStatusStore jobStatusStore;

    @MockComponent
    private UserTrustManager userTrustManager;

    @MockComponent
    private Provider<XWikiContext> contextProvider;

    @MockComponent
    private EventStore eventStore;

    private SpamChecker spamChecker;

    @BeforeComponent
    void beforeComponent() throws Exception
    {
        this.componentManager.registerComponent(ComponentManager.class, "context", this.componentManager);
        this.spamChecker = this.componentManager.registerMockComponent(SpamChecker.class, "simple");
    }

    @Test
    void isSpamWithContent() throws Exception
    {
        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        SpamCheckerResult result = mock(SpamCheckerResult.class);
        when(this.spamChecker.isSpam(any(Reader.class), any())).thenReturn(result);

        assertSame(result, this.scriptService.isSpam("simple", "content", Collections.emptyMap()));
    }

    @Test
    void countEvents() throws Exception
    {
        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        SimpleEventQuery query = new SimpleEventQuery(0, 1);
        EventSearchResult result = mock(EventSearchResult.class);
        when(result.getTotalHits()).thenReturn(42L);
        when(this.eventStore.search(query)).thenReturn(result);

        assertEquals(42L, this.scriptService.countEvents(query));
        verify(result).close();
    }

    @Test
    void countEventsDoesNotLoadThem() throws Exception
    {
        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        // The queries of createEventQuery() have no limit: searching with it would load all the matching events.
        SimpleEventQuery query = (SimpleEventQuery) this.scriptService.createEventQuery();
        query.setOffset(10);
        long[] searchedPage = new long[2];
        EventSearchResult result = mock(EventSearchResult.class);
        when(result.getTotalHits()).thenReturn(324000L);
        when(this.eventStore.search(query)).thenAnswer(invocation -> {
            searchedPage[0] = query.getLimit();
            searchedPage[1] = query.getOffset();
            return result;
        });

        assertEquals(324000L, this.scriptService.countEvents(query));
        assertEquals(0L, searchedPage[0]);
        assertEquals(0L, searchedPage[1]);
        // The query is given back as it was, to be used for a search afterwards.
        assertEquals(-1L, query.getLimit());
        assertEquals(10L, query.getOffset());
    }

    @Test
    void countEventsWhenNoProgrammingRights()
    {
        AntiSpamException exception = assertThrows(AntiSpamException.class,
            () -> this.scriptService.countEvents(new SimpleEventQuery()));

        assertEquals("You need Programming Rights to access this api", exception.getMessage());
        verifyNoInteractions(this.eventStore);
    }

    @Test
    void isSpamWithContentWhenNoProgrammingRights()
    {
        Map<String, Object> parameters = Collections.emptyMap();

        AntiSpamException exception =
            assertThrows(AntiSpamException.class, () -> this.scriptService.isSpam("simple", "content", parameters));

        assertEquals("You need Programming Rights to access this api", exception.getMessage());
        verifyNoInteractions(this.spamChecker);
    }

    @Test
    void isSpamWithDocumentWhenNoProgrammingRights()
    {
        Document document = mock(Document.class);
        Map<String, Object> parameters = Collections.emptyMap();

        AntiSpamException exception =
            assertThrows(AntiSpamException.class, () -> this.scriptService.isSpam("simple", document, parameters));

        assertEquals("You need Programming Rights to access this api", exception.getMessage());
        verifyNoInteractions(this.spamChecker);
        verifyNoInteractions(document);
    }

    @Test
    void getCurrentCleanAuthorJobStatus()
    {
        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        Job job = mock(Job.class);
        JobStatus jobStatus = mock(JobStatus.class);
        when(job.getStatus()).thenReturn(jobStatus);
        when(this.jobExecutor.getJob(anyList())).thenReturn(job);

        assertSame(jobStatus, this.scriptService.getCurrentCleanAuthorJobStatus());
    }

    @Test
    void getCurrentCleanAuthorJobStatusOnceFinished()
    {
        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        JobStatus lastJobStatus = mock(JobStatus.class);
        when(this.jobStatusStore.getJobStatus(List.of("cleanAuthors"))).thenReturn(lastJobStatus);

        assertSame(lastJobStatus, this.scriptService.getCurrentCleanAuthorJobStatus());
    }

    @Test
    void getCurrentCleanAuthorJobStatusWhenNoProgrammingRights()
    {
        assertNull(this.scriptService.getCurrentCleanAuthorJobStatus());
        verifyNoInteractions(this.jobExecutor);
    }

    @Test
    void getKnownUserReferences() throws Exception
    {
        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        when(this.cleaner.getKnownUserReferences()).thenReturn(Collections.singleton(USER_REFERENCE));

        assertEquals(List.of(USER_REFERENCE), this.scriptService.getKnownUserReferences());
    }

    @Test
    void getKnownUserReferencesWhenNoProgrammingRights()
    {
        AntiSpamException exception =
            assertThrows(AntiSpamException.class, () -> this.scriptService.getKnownUserReferences());

        assertEquals("You need Programming Rights to access this api", exception.getMessage());
        verifyNoInteractions(this.cleaner);
    }

    @Test
    void isProtectedUser()
    {
        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        when(this.protectionManager.isProtectedUser(USER_REFERENCE, DOCUMENT_REFERENCE)).thenReturn(true);

        assertTrue(this.scriptService.isProtectedUser(USER_REFERENCE, DOCUMENT_REFERENCE));
    }

    @Test
    void isProtectedUserWhenNoProgrammingRights()
    {
        assertFalse(this.scriptService.isProtectedUser(USER_REFERENCE, DOCUMENT_REFERENCE));
        verifyNoInteractions(this.protectionManager);
    }

    @Test
    void getLogEntries() throws Exception
    {
        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        List<SpamLogEntry> entries = List.of(new SpamLogEntry(USER_REFERENCE, DOCUMENT_REFERENCE,
            SpamLogEntry.Reason.KEYWORDS, SpamLogEntry.Source.SCAN));
        when(this.spamLog.getEntries(0, 50, true)).thenReturn(entries);

        assertSame(entries, this.scriptService.getLogEntries(0, 50, true));
    }

    @Test
    void getDisabledSpammersWhenNoProgrammingRights()
    {
        assertThrows(AntiSpamException.class, () -> this.scriptService.getDisabledSpammers(30));

        verifyNoInteractions(this.cleaner);
    }

    @Test
    void countDisabledSpammersWhenNoProgrammingRights()
    {
        assertThrows(AntiSpamException.class, () -> this.scriptService.countDisabledSpammers(30));

        verifyNoInteractions(this.cleaner);
    }

    @Test
    void isTrustedUser() throws Exception
    {
        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        DocumentReference userReference = new DocumentReference("xwiki", "XWiki", "User");
        when(this.userTrustManager.isTrustedUser(userReference, null)).thenReturn(true);

        assertTrue(this.scriptService.isTrustedUser(userReference));
        assertFalse(this.scriptService.isTrustedUser(new DocumentReference("xwiki", "XWiki", "Other")));
    }

    @Test
    void isTrustedUserWhenNoProgrammingRights()
    {
        DocumentReference userReference = new DocumentReference("xwiki", "XWiki", "User");

        assertThrows(AntiSpamException.class, () -> this.scriptService.isTrustedUser(userReference));

        verifyNoInteractions(this.userTrustManager);
    }

    @Test
    void countLogEntriesWhenNoProgrammingRights()
    {
        AntiSpamException exception = assertThrows(AntiSpamException.class,
            () -> this.scriptService.countLogEntries(null, null, SpamLogEntry.Status.TO_REVIEW));

        assertEquals("You need Programming Rights to access this api", exception.getMessage());
        verifyNoInteractions(this.spamLog);
    }

    @Test
    void getLogEntriesWhenNoProgrammingRights()
    {
        AntiSpamException exception =
            assertThrows(AntiSpamException.class, () -> this.scriptService.getLogEntries(0, 50, false));

        assertEquals("You need Programming Rights to access this api", exception.getMessage());
        verifyNoInteractions(this.spamLog);
    }

    @Test
    void scan() throws Exception
    {
        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        Job job = mock(Job.class);
        when(this.jobExecutor.execute(eq(SpamScanRequest.JOB_TYPE), any())).thenReturn(job);
        Date since = new Date();

        assertSame(job, this.scriptService.scan(since, true));

        ArgumentCaptor<SpamScanRequest> requestCaptor = ArgumentCaptor.forClass(SpamScanRequest.class);
        verify(this.jobExecutor).execute(eq(SpamScanRequest.JOB_TYPE), requestCaptor.capture());
        assertEquals(since, requestCaptor.getValue().getSince());
        assertTrue(requestCaptor.getValue().isProfilesOnly());
        assertEquals(List.of(SpamScanRequest.JOB_TYPE), requestCaptor.getValue().getId());
    }

    @Test
    void cleanAuthorsWhenAlreadyRunning() throws Exception
    {
        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        Job runningJob = mock(Job.class);
        JobStatus runningStatus = mock(JobStatus.class);
        when(runningJob.getStatus()).thenReturn(runningStatus);
        when(runningStatus.getState()).thenReturn(JobStatus.State.RUNNING);
        when(this.jobExecutor.getJob(List.of(DeleteAuthorsJob.TYPE))).thenReturn(runningJob);

        // A form submitted twice doesn't start a second deletion: the running one is followed instead.
        assertSame(runningJob, this.scriptService.cleanAuthors(List.of(USER_REFERENCE), true));

        verify(this.jobExecutor, never()).execute(any(), any());
    }

    @Test
    void getChanges() throws Exception
    {
        AuthorChanges changes = new AuthorChanges(Set.of(DOCUMENT_REFERENCE), Set.of());
        when(this.cleaner.getChanges(USER_REFERENCE, 10)).thenReturn(changes);

        assertThrows(AntiSpamException.class, () -> this.scriptService.getChanges(USER_REFERENCE, 10));

        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);

        assertSame(changes, this.scriptService.getChanges(USER_REFERENCE, 10));
    }

    @Test
    void scanWhenAlreadyRunning() throws Exception
    {
        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        Job runningJob = mock(Job.class);
        JobStatus runningStatus = mock(JobStatus.class);
        when(runningJob.getStatus()).thenReturn(runningStatus);
        when(runningStatus.getState()).thenReturn(JobStatus.State.RUNNING);
        when(this.jobExecutor.getJob(List.of(SpamScanRequest.JOB_TYPE))).thenReturn(runningJob);

        // A form submitted twice doesn't start a second scan: the running one is followed instead.
        assertSame(runningJob, this.scriptService.scan(null, false));

        verify(this.jobExecutor, never()).execute(any(), any());
    }

    @Test
    void findSpamWhenAnotherSearchIsRunning() throws Exception
    {
        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        Job runningJob = mock(Job.class);
        JobStatus runningStatus = mock(JobStatus.class);
        when(runningJob.getStatus()).thenReturn(runningStatus);
        when(runningStatus.getState()).thenReturn(JobStatus.State.RUNNING);
        when(this.jobExecutor.getJob(List.of(SpamScanRequest.SEARCH_JOB_ID))).thenReturn(runningJob);

        // The caller is told that its search hasn't been started, rather than given the results of another one.
        assertNull(this.scriptService.findSpam("casino", null, false));

        verify(this.jobExecutor, never()).execute(any(), any());
    }

    @Test
    void cleanUpWhenAlreadyRunning() throws Exception
    {
        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        Job runningJob = mock(Job.class);
        JobStatus runningStatus = mock(JobStatus.class);
        when(runningJob.getStatus()).thenReturn(runningStatus);
        when(runningStatus.getState()).thenReturn(JobStatus.State.RUNNING);
        when(this.jobExecutor.getJob(List.of(SpamCleanupRequest.JOB_TYPE))).thenReturn(runningJob);

        // The cleanup started by hand while the scheduled one runs follows the running one.
        assertSame(runningJob, this.scriptService.cleanUp());

        verify(this.jobExecutor, never()).execute(any(), any());
    }

    @Test
    void cleanAuthorsOnceTheLastOneIsFinished() throws Exception
    {
        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        Job finishedJob = mock(Job.class);
        JobStatus finishedStatus = mock(JobStatus.class);
        when(finishedJob.getStatus()).thenReturn(finishedStatus);
        when(finishedStatus.getState()).thenReturn(JobStatus.State.FINISHED);
        when(this.jobExecutor.getJob(List.of(DeleteAuthorsJob.TYPE))).thenReturn(finishedJob);
        Job job = mock(Job.class);
        when(this.jobExecutor.execute(eq(DeleteAuthorsJob.TYPE), any())).thenReturn(job);

        assertSame(job, this.scriptService.cleanAuthors(List.of(USER_REFERENCE), true));
    }

    @Test
    void scanWhenNoProgrammingRights()
    {
        AntiSpamException exception =
            assertThrows(AntiSpamException.class, () -> this.scriptService.scan(null, false));

        assertEquals("You need Programming Rights to access this api", exception.getMessage());
        verifyNoInteractions(this.jobExecutor);
    }

    @Test
    void findSpam() throws Exception
    {
        assertThrows(AntiSpamException.class, () -> this.scriptService.findSpam("casino", null, false));

        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        Job job = mock(Job.class);
        when(this.jobExecutor.execute(eq(SpamScanRequest.JOB_TYPE), any())).thenReturn(job);

        assertSame(job, this.scriptService.findSpam("casino", null, false));
        // Without keywords, the spam keywords of each wiki are searched.
        assertSame(job, this.scriptService.findSpam(" ", null, true));

        ArgumentCaptor<SpamScanRequest> requestCaptor = ArgumentCaptor.forClass(SpamScanRequest.class);
        verify(this.jobExecutor, times(2)).execute(eq(SpamScanRequest.JOB_TYPE), requestCaptor.capture());
        SpamScanRequest request = requestCaptor.getAllValues().get(0);
        assertEquals("casino", request.getTestedKeywords());
        assertFalse(request.isAllKeywords());
        assertTrue(request.isSearch());
        // Searches have their own identifier, so that a scan doesn't replace the pages found.
        assertEquals(List.of(SpamScanRequest.SEARCH_JOB_ID), request.getId());
        assertNull(request.getSince());
        assertFalse(request.isProfilesOnly());
        request = requestCaptor.getAllValues().get(1);
        assertNull(request.getTestedKeywords());
        assertTrue(request.isAllKeywords());
        assertTrue(request.isSearch());
        assertTrue(request.isProfilesOnly());
    }

    @Test
    void getKeywordMatches()
    {
        SpamScanJobStatus status = new SpamScanJobStatus(SpamScanRequest.JOB_TYPE, new SpamScanRequest(), null,
            null, null);
        KeywordMatch match = new KeywordMatch(DOCUMENT_REFERENCE, USER_REFERENCE, Map.of("casino", "casino"));
        status.addKeywordMatch(match);
        when(this.jobStatusStore.getJobStatus(List.of(SpamScanRequest.SEARCH_JOB_ID))).thenReturn(status);

        assertEquals(List.of(), this.scriptService.getKeywordMatches());

        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        assertEquals(List.of(match), this.scriptService.getKeywordMatches());

        // No search has been done since the last restart.
        when(this.jobStatusStore.getJobStatus(List.of(SpamScanRequest.SEARCH_JOB_ID))).thenReturn(null);
        assertEquals(List.of(), this.scriptService.getKeywordMatches());
    }

    @Test
    void purgeAuthorsAndLogThem() throws Exception
    {
        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        DocumentReference adminReference = new DocumentReference("xwiki", "XWiki", "Admin");
        XWikiContext xcontext = mock(XWikiContext.class);
        when(xcontext.getUserReference()).thenReturn(adminReference);
        when(this.contextProvider.get()).thenReturn(xcontext);
        Map<DocumentReference, Map<String, String>> matches = Map.of(USER_REFERENCE, Map.of("casino", "casino"));

        this.scriptService.purgeAuthors(List.of(USER_REFERENCE), matches);

        ArgumentCaptor<PurgeAuthorsRequest> requestCaptor = ArgumentCaptor.forClass(PurgeAuthorsRequest.class);
        verify(this.jobExecutor).execute(eq(PurgeAuthorsRequest.JOB_TYPE), requestCaptor.capture());
        assertEquals(matches, requestCaptor.getValue().getLoggedMatches());
        assertEquals(adminReference, requestCaptor.getValue().getReviewerReference());
    }

    @Test
    void getCurrentScanJobStatus()
    {
        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        Job job = mock(Job.class);
        JobStatus runningJobStatus = mock(JobStatus.class);
        when(job.getStatus()).thenReturn(runningJobStatus);
        when(this.jobExecutor.getJob(List.of(SpamScanRequest.JOB_TYPE))).thenReturn(job, (Job) null);
        JobStatus lastJobStatus = mock(JobStatus.class);
        when(this.jobStatusStore.getJobStatus(List.of(SpamScanRequest.JOB_TYPE))).thenReturn(lastJobStatus);

        assertSame(runningJobStatus, this.scriptService.getCurrentScanJobStatus());
        // Once finished, the status of the job comes from the store.
        assertSame(lastJobStatus, this.scriptService.getCurrentScanJobStatus());
    }

    @Test
    void getCurrentSearchJobStatus()
    {
        assertNull(this.scriptService.getCurrentSearchJobStatus());

        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        JobStatus searchJobStatus = mock(JobStatus.class);
        when(this.jobStatusStore.getJobStatus(List.of(SpamScanRequest.SEARCH_JOB_ID))).thenReturn(searchJobStatus);
        when(this.jobStatusStore.getJobStatus(List.of(SpamScanRequest.JOB_TYPE))).thenReturn(mock(JobStatus.class));

        // The status of the last search, not of the last scan.
        assertSame(searchJobStatus, this.scriptService.getCurrentSearchJobStatus());
    }

    @Test
    void getCurrentScanJobStatusWhenNoProgrammingRights()
    {
        assertNull(this.scriptService.getCurrentScanJobStatus());
        verifyNoInteractions(this.jobExecutor, this.jobStatusStore);
    }

    @Test
    void purgeAuthors() throws Exception
    {
        assertThrows(AntiSpamException.class, () -> this.scriptService.purgeAuthors(List.of(USER_REFERENCE)));
        assertNull(this.scriptService.getCurrentPurgeJobStatus());

        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        Job job = mock(Job.class);
        when(this.jobExecutor.execute(eq(PurgeAuthorsRequest.JOB_TYPE), any())).thenReturn(job);

        assertSame(job, this.scriptService.purgeAuthors(List.of(USER_REFERENCE)));

        ArgumentCaptor<PurgeAuthorsRequest> requestCaptor = ArgumentCaptor.forClass(PurgeAuthorsRequest.class);
        verify(this.jobExecutor).execute(eq(PurgeAuthorsRequest.JOB_TYPE), requestCaptor.capture());
        assertEquals(List.of(USER_REFERENCE), requestCaptor.getValue().getAuthorReferences());
        // Its status is found by its identifier once it's finished.
        assertEquals(List.of(PurgeAuthorsRequest.JOB_TYPE), requestCaptor.getValue().getId());
    }

    @Test
    void purgeAuthorsWhenAnotherPurgeIsRunning() throws Exception
    {
        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        Job runningJob = mock(Job.class);
        JobStatus runningStatus = mock(JobStatus.class);
        when(runningJob.getStatus()).thenReturn(runningStatus);
        when(runningStatus.getState()).thenReturn(JobStatus.State.RUNNING);
        when(this.jobExecutor.getJob(List.of(PurgeAuthorsRequest.JOB_TYPE))).thenReturn(runningJob);

        // The caller is told that the authors it asked for won't be purged, rather than given the running job.
        assertNull(this.scriptService.purgeAuthors(List.of(USER_REFERENCE)));

        verify(this.jobExecutor, never()).execute(any(), any());
    }

    @Test
    void cleanUp() throws Exception
    {
        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        Job job = mock(Job.class);
        when(this.jobExecutor.execute(eq(SpamCleanupRequest.JOB_TYPE), any())).thenReturn(job);

        assertSame(job, this.scriptService.cleanUp());

        ArgumentCaptor<SpamCleanupRequest> requestCaptor = ArgumentCaptor.forClass(SpamCleanupRequest.class);
        verify(this.jobExecutor).execute(eq(SpamCleanupRequest.JOB_TYPE), requestCaptor.capture());
        assertEquals(List.of(SpamCleanupRequest.JOB_TYPE), requestCaptor.getValue().getId());
        // The users can be restored, and their deletion doesn't swamp the activity stream.
        assertTrue(requestCaptor.getValue().isToRecycleBin());
        assertTrue(requestCaptor.getValue().skipEventStreamRecording());
    }

    @Test
    void cleanUpWhenNoProgrammingRights()
    {
        AntiSpamException exception = assertThrows(AntiSpamException.class, () -> this.scriptService.cleanUp());

        assertEquals("You need Programming Rights to access this api", exception.getMessage());
        verifyNoInteractions(this.jobExecutor);
    }

    @Test
    void purgeAuthor() throws Exception
    {
        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        DocumentReference spammerReference = new DocumentReference("xwiki", "XWiki", "Spammer");
        when(this.cleaner.purgeAuthor(spammerReference)).thenReturn(true);

        assertTrue(this.scriptService.purgeAuthor(spammerReference));
    }

    @Test
    void hasContributedOutsideProfile() throws Exception
    {
        DocumentReference userReference = new DocumentReference("xwiki", "XWiki", "User");
        when(this.cleaner.hasContributedOutsideProfile(userReference)).thenReturn(true);

        // Without Programming Rights, the users are reported as not having contributed.
        assertFalse(this.scriptService.hasContributedOutsideProfile(userReference));

        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        assertTrue(this.scriptService.hasContributedOutsideProfile(userReference));
    }

    @Test
    void purgeAuthorWhenNoProgrammingRights()
    {
        DocumentReference spammerReference = new DocumentReference("xwiki", "XWiki", "Spammer");

        AntiSpamException exception =
            assertThrows(AntiSpamException.class, () -> this.scriptService.purgeAuthor(spammerReference));

        assertEquals("You need Programming Rights to access this api", exception.getMessage());
        verifyNoInteractions(this.cleaner);
    }

    @Test
    void getCurrentCleanupJobStatus()
    {
        when(this.authorizationManager.hasAccess(Right.PROGRAM)).thenReturn(true);
        JobStatus lastJobStatus = mock(JobStatus.class);
        when(this.jobStatusStore.getJobStatus(List.of(SpamCleanupRequest.JOB_TYPE))).thenReturn(lastJobStatus);

        assertSame(lastJobStatus, this.scriptService.getCurrentCleanupJobStatus());
    }
}
