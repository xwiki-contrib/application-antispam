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
import java.io.StringReader;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CompletableFuture;

import javax.inject.Inject;
import javax.inject.Named;
import javax.inject.Provider;
import javax.inject.Singleton;

import org.apache.commons.lang3.StringUtils;
import org.slf4j.Logger;
import org.xwiki.component.annotation.Component;
import org.xwiki.component.manager.ComponentLookupException;
import org.xwiki.component.manager.ComponentManager;
import org.xwiki.contrib.antispam.AuthorChanges;
import org.xwiki.contrib.antispam.KeywordMatch;
import org.xwiki.contrib.antispam.MatchingReference;
import org.xwiki.contrib.antispam.SpamChecker;
import org.xwiki.contrib.antispam.SpamCheckerProtectionManager;
import org.xwiki.contrib.antispam.SpamCheckerResult;
import org.xwiki.contrib.antispam.SpamCleaner;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.contrib.antispam.internal.DeleteAuthorRequest;
import org.xwiki.contrib.antispam.internal.DeleteAuthorsJob;
import org.xwiki.contrib.antispam.internal.PurgeAuthorsRequest;
import org.xwiki.contrib.antispam.internal.SpamCleanupRequest;
import org.xwiki.contrib.antispam.internal.SpamScanJobStatus;
import org.xwiki.contrib.antispam.internal.SpamScanRequest;
import org.xwiki.contrib.antispam.SpamLog;
import org.xwiki.contrib.antispam.SpamLogEntry;
import org.xwiki.contrib.antispam.UserTrustManager;
import org.xwiki.eventstream.Event;
import org.xwiki.eventstream.EventQuery;
import org.xwiki.eventstream.EventSearchResult;
import org.xwiki.eventstream.EventStore;
import org.xwiki.eventstream.EventStreamException;
import org.xwiki.eventstream.query.SimpleEventQuery;
import org.xwiki.job.Job;
import org.xwiki.job.JobExecutor;
import org.xwiki.job.JobStatusStore;
import org.xwiki.job.Request;
import org.xwiki.job.event.status.JobStatus;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.EntityReferenceSerializer;
import org.xwiki.script.service.ScriptService;
import org.xwiki.security.authorization.ContextualAuthorizationManager;
import org.xwiki.security.authorization.Right;
import org.xwiki.stability.Unstable;

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.api.Document;
import com.xpn.xwiki.util.Programming;

/**
 * Script service for the AntiSpam application.
 *
 * @version $Id$
 */
@Component
@Named("antispam")
@Singleton
public class AntiSpamScriptService implements ScriptService
{
    @Inject
    private Logger logger;

    @Inject
    private SpamCleaner cleaner;

    @Inject
    @Named("context")
    private Provider<ComponentManager> componentManagerProvider;

    @Inject
    private Provider<XWikiContext> contextProvider;

    @Inject
    private ContextualAuthorizationManager authorizationManager;

    @Inject
    private JobExecutor jobExecutor;

    @Inject
    private EntityReferenceSerializer<String> entityReferenceSerializer;

    @Inject
    private EventStore eventStore;

    @Inject
    private SpamCheckerProtectionManager protectionManager;

    @Inject
    private SpamLog spamLog;

    @Inject
    private UserTrustManager userTrustManager;

    @Inject
    private JobStatusStore jobStatusStore;

    /**
     * See {@link SpamCleaner#getMatchingDocuments(String, int, int)}.
     *
     * @param solrQueryString the solr query string to use to search for matching documents
     * @param nb the number of matching documents to return
     * @param offset the start position in the full list of matching documents
     */
    @Programming
    public List<MatchingReference> getMatchingDocuments(String solrQueryString, int nb, int offset)
        throws AntiSpamException
    {
        checkForProgrammingRights();
        return this.cleaner.getMatchingDocuments(solrQueryString, nb, offset);
    }

    /**
     * @param matchingReferences the list of matching references from which to extract the document reference list
     * @return the set of all document references extracted from the passed matching references parameter, sorted
     *         by their natural order
     */
    @Programming
    public Set<DocumentReference> getLastAuthorReferences(Collection<MatchingReference> matchingReferences)
        throws AntiSpamException
    {
        checkForProgrammingRights();
        // Use a sorted set so that the returned authors always come out in the same order: DocumentReference
        // hash codes are not stable across JVM runs (EntityReference.hashCode() mixes in the identity hash code
        // of the EntityType enum), and thus a HashSet would display the authors in a different order from one
        // restart to the next.
        Set<DocumentReference> lastAuthorReferences = new TreeSet<>();
        for (MatchingReference matchingReference : matchingReferences) {
            // Remove null author references (meaning the guest user AFAIK) since that would cause some NPE down the
            // line when it's used (unless the calling code checks for it, but best to remove it for safety,
            // especially as we don't care about cleaning guest user ;)).
            if (matchingReference != null && matchingReference.getLastAuthorReference() != null) {
                lastAuthorReferences.add(matchingReference.getLastAuthorReference());
            }
        }
        return lastAuthorReferences;
    }

    /**
     * See {@link SpamCleaner#cleanDocument(DocumentReference, Collection, boolean)}.
     *
     * @param documentReference the reference to the document to clean from spam
     * @param authorReferences the references to the authors for which to remove all changes from the document
     * @param skipActivityStream if true then don't generate events in the Activity Stream for the changes made to
     * @throws AntiSpamException if an error occurs
     */
    @Programming
    public void cleanDocument(DocumentReference documentReference, Collection<DocumentReference> authorReferences,
        boolean skipActivityStream) throws AntiSpamException
    {
        checkForProgrammingRights();
        this.cleaner.cleanDocument(documentReference, authorReferences, skipActivityStream);
    }

    /**
     * See {@link SpamCleaner#getChanges(DocumentReference, int)}.
     *
     * @param authorReference the author whose changes to find
     * @param limit the maximum number of pages in each of the two sets returned
     * @return the pages changed by the author, other than their profile, split by how their changes can be removed
     * @throws AntiSpamException if the current author doesn't have Programming Rights or the pages cannot be found
     * @since 1.14.0
     */
    @Unstable
    @Programming
    public AuthorChanges getChanges(DocumentReference authorReference, int limit) throws AntiSpamException
    {
        checkForProgrammingRights();
        return this.cleaner.getChanges(authorReference, limit);
    }

    /**
     * See {@link SpamCleaner#purgeAuthor(DocumentReference)}.
     *
     * @param authorReference the reference to the spammer
     * @return {@code false} if nothing has been done because the user is protected, {@code true} otherwise
     * @throws AntiSpamException when the current author doesn't have Programming Rights or an error occurs
     * @since 1.14.0
     */
    @Unstable
    @Programming
    public boolean purgeAuthor(DocumentReference authorReference) throws AntiSpamException
    {
        checkForProgrammingRights();
        return this.cleaner.purgeAuthor(authorReference);
    }

    /**
     * See {@link SpamCleaner#hasContributedOutsideProfile(DocumentReference)}.
     *
     * @param authorReference the reference to the user to check
     * @return {@code true} if the user has changed pages other than their own profile, {@code false} otherwise or if
     *         the current author doesn't have Programming Rights
     * @throws AntiSpamException if an error occurs
     * @since 1.14.0
     */
    @Unstable
    @Programming
    public boolean hasContributedOutsideProfile(DocumentReference authorReference) throws AntiSpamException
    {
        return hasProgrammingRights() && this.cleaner.hasContributedOutsideProfile(authorReference);
    }

    @Programming
    public Set<DocumentReference> getDocumentsForAuthor(DocumentReference authorReference, int nb, int offset)
        throws AntiSpamException
    {
        checkForProgrammingRights();
        return this.cleaner.getDocumentsForAuthor(authorReference, nb, offset);
    }

    /**
     * See {@link SpamChecker#isSpam(java.io.Reader, Map)}.
     *
     * @param checkerHint the hint to use to find the spam checker to use
     * @param content the content to check for spam
     * @param parameters the parameters to pass to the spam checker
     * @return the result of the check, with the details
     * @throws AntiSpamException if an error occurs or if the current author doesn't have Programming Rights
     */
    @Programming
    public SpamCheckerResult isSpam(String checkerHint, String content, Map<String, Object> parameters)
        throws AntiSpamException
    {
        checkForProgrammingRights();
        return getSpamChecker(checkerHint).isSpam(new StringReader(content), parameters);
    }

    /**
     * See {@link SpamChecker#isSpam(Reader, Map)}.
     *
     * @param checkerHint the hint to use to find the spam checker to use
     * @param document the document to check for spam
     * @param parameters the parameters to pass to the spam checker
     * @return the result of the check, with the details
     * @throws AntiSpamException if an error occurs or if the current author doesn't have Programming Rights
     */
    @Programming
    public SpamCheckerResult isSpam(String checkerHint, Document document, Map<String, Object> parameters)
        throws AntiSpamException
    {
        checkForProgrammingRights();
        try {
            return isSpam(checkerHint, document.getXMLContent(), parameters);
        } catch (Exception e) {
            throw new AntiSpamException(String.format("Error getting XML content for [%s]",
                document.getDocumentReference()), e);
        }
    }

    /**
     *
     * @since 1.8
     */
    @Programming
    public List<DocumentReference> getInactiveAuthors(int elapsedDays, boolean cleanAuthorsWithAvatars, int count)
        throws AntiSpamException
    {
        checkForProgrammingRights();
        return this.cleaner.getInactiveAuthors(elapsedDays, cleanAuthorsWithAvatars, count);
    }

    /**
     * @since 1.8
     */
    @Programming
    public Job cleanAuthors(List<DocumentReference> authorReferences, boolean skipEventStreamRecording)
        throws AntiSpamException
    {
        checkForProgrammingRights();
        DeleteAuthorRequest request = new DeleteAuthorRequest();
        request.setId(DeleteAuthorsJob.TYPE);
        request.setAuthorReferences(authorReferences);
        request.setSkipEventStream(skipEventStreamRecording);
        request.setVerbose(true);

        return startJob(DeleteAuthorsJob.TYPE, request, "Failed to execute the clean authors job");
    }

    /**
     * @return the status of the running clean authors job, or of the last one, {@code null} if there's none or if the
     *         current author doesn't have Programming Rights
     * @since 1.8
     */
    @Programming
    public JobStatus getCurrentCleanAuthorJobStatus()
    {
        return getLastJobStatus(DeleteAuthorsJob.TYPE);
    }

    /**
     * @return the references to the known users
     * @throws AntiSpamException if an error occurs or if the current author doesn't have Programming Rights
     * @since 1.8
     */
    @Programming
    public List<DocumentReference> getKnownUserReferences() throws AntiSpamException
    {
        checkForProgrammingRights();
        return new ArrayList<>(this.cleaner.getKnownUserReferences());
    }

    private SpamChecker getSpamChecker(String hint) throws AntiSpamException
    {
        try {
            return this.componentManagerProvider.get().getInstance(SpamChecker.class, hint);
        } catch (ComponentLookupException e) {
            throw new AntiSpamException(String.format("Spam checker for hint [%s] is not available in the system.",
                hint), e);
        }
    }

    /**
     * Search for events in the Event store.
     *
     * @param query the query to use to search for events
     * @return the list of matching events
     * @throws AntiSpamException if the search fails
     * @since 1.9
     */
    @Programming
    public List<Event> searchEvents(EventQuery query) throws AntiSpamException
    {
        checkForProgrammingRights();
        List<Event> events = new ArrayList<>();
        try {
            EventSearchResult result = this.eventStore.search(query);
            result.stream().forEach(events::add);
        } catch (EventStreamException e) {
            String message = String.format("Failed to search for events using query [%s]", query);
            throw new AntiSpamException(message, e);
        }
        return events;
    }

    /**
     * Count the events matching a query in the Event store, whatever the limit of the query. The events themselves
     * are not loaded when the query is a {@link SimpleEventQuery}, such as the ones of {@link #createEventQuery()}:
     * it's then searched with a limit of 0, and given back unchanged.
     *
     * @param query the query to use to search for events
     * @return the number of matching events
     * @throws AntiSpamException if the current author doesn't have Programming Rights or the search fails
     * @since 1.14.0
     */
    @Unstable
    @Programming
    public long countEvents(EventQuery query) throws AntiSpamException
    {
        checkForProgrammingRights();
        if (query instanceof SimpleEventQuery simpleQuery) {
            // A query without limit, such as the ones of createEventQuery(), would make the event store load all the
            // matching events, i.e. possibly all the events of the wiki, only to count them.
            long limit = simpleQuery.getLimit();
            long offset = simpleQuery.getOffset();
            simpleQuery.setLimit(0).setOffset(0);
            try {
                return getTotalHits(query);
            } finally {
                simpleQuery.setLimit(limit).setOffset(offset);
            }
        }
        return getTotalHits(query);
    }

    private long getTotalHits(EventQuery query) throws AntiSpamException
    {
        try (EventSearchResult result = this.eventStore.search(query)) {
            return result.getTotalHits();
        } catch (Exception e) {
            throw new AntiSpamException(String.format("Failed to count the events matching query [%s]", query), e);
        }
    }

    /**
     * Delete an event from the Event store.
     *
     * @param eventId the id of the event to delete
     * @return a future to the deleted event
     * @throws AntiSpamException if the deletion fails
     * @since 1.9
     */
    @Programming
    public CompletableFuture<Optional<Event>> deleteEvent(String eventId) throws AntiSpamException
    {
        checkForProgrammingRights();
        return this.eventStore.deleteEvent(eventId);
    }

    /**
     * Delete an event from the Event store.
     *
     * @param event the event to delete
     * @return a future to the deleted event
     * @throws AntiSpamException if the deletion fails
     * @since 1.9
     */
    @Programming
    public CompletableFuture<Optional<Event>> deleteEvent(Event event) throws AntiSpamException
    {
        checkForProgrammingRights();
        return this.eventStore.deleteEvent(event);
    }

    /**
     * @return an empty simple event query
     * @since 1.9
     */
    public EventQuery createEventQuery()
    {
        return new SimpleEventQuery();
    }

    /**
     * @param authorReference the reference to the author to check
     * @param documentReference the reference to the document on which to check if the user has Admin rights
     * @return {@code true} if the passed user is a protected user, {@code false} otherwise or if the current author
     *         doesn't have Programming Rights
     * @since 1.9
     */
    @Programming
    public boolean isProtectedUser(DocumentReference authorReference, DocumentReference documentReference)
    {
        return hasProgrammingRights() && this.protectionManager.isProtectedUser(authorReference, documentReference);
    }

    /**
     * @param userReference the reference to the user to check
     * @return {@code true} if the user is protected or has already contributed enough to the wiki (see
     *         {@link UserTrustManager}), {@code false} otherwise
     * @throws AntiSpamException if the current author doesn't have Programming Rights or the changes of the user
     *         cannot be counted
     * @since 1.14.0
     */
    @Unstable
    @Programming
    public boolean isTrustedUser(DocumentReference userReference) throws AntiSpamException
    {
        checkForProgrammingRights();
        return this.userTrustManager.isTrustedUser(userReference, null);
    }

    /**
     * @param offset the number of entries to skip
     * @param limit the maximum number of entries to return
     * @param toReviewOnly {@code true} to only return the entries still to review (see
     *        {@link SpamLogEntry.Status#TO_REVIEW})
     * @return the entries of the spam log, most recent first
     * @throws AntiSpamException if the current author doesn't have Programming Rights or the log cannot be read
     * @since 1.14.0
     */
    @Unstable
    @Programming
    public List<SpamLogEntry> getLogEntries(int offset, int limit, boolean toReviewOnly) throws AntiSpamException
    {
        checkForProgrammingRights();
        return this.spamLog.getEntries(offset, limit, toReviewOnly);
    }

    /**
     * @param elapsedDays the minimum number of days since the users have been disabled
     * @return the users disabled as spammers for more than the passed number of days, except the protected users,
     *         i.e. the users that the cleanup deletes when configured with this delay
     * @throws AntiSpamException if the current author doesn't have Programming Rights or the users cannot be found
     * @since 1.14.0
     */
    @Unstable
    @Programming
    public List<DocumentReference> getDisabledSpammers(int elapsedDays) throws AntiSpamException
    {
        checkForProgrammingRights();
        return this.cleaner.getDisabledSpammers(elapsedDays);
    }

    /**
     * See {@link SpamCleaner#countDisabledSpammers(int)}.
     *
     * @param elapsedDays the minimum number of days since the users have been disabled
     * @return the number of users disabled as spammers for more than the passed number of days, protected users
     *         included
     * @throws AntiSpamException if the current author doesn't have Programming Rights or an error occurs
     * @since 1.14.1
     */
    @Unstable
    @Programming
    public long countDisabledSpammers(int elapsedDays) throws AntiSpamException
    {
        checkForProgrammingRights();
        return this.cleaner.countDisabledSpammers(elapsedDays);
    }

    /**
     * @param since the date from which to count the entries, {@code null} to count all of them
     * @param source the source of the entries to count, {@code null} for any source
     * @param status the status of the entries to count, {@code null} for any status
     * @return the number of matching entries of the spam log
     * @throws AntiSpamException if the current author doesn't have Programming Rights or the log cannot be read
     * @since 1.14.0
     */
    @Unstable
    @Programming
    public long countLogEntries(Date since, SpamLogEntry.Source source, SpamLogEntry.Status status)
        throws AntiSpamException
    {
        checkForProgrammingRights();
        return this.spamLog.countEntries(since, source, status);
    }

    /**
     * Scan pages for the spam that went through the checks done when saving them, in a job. The authors of the spam
     * found are disabled unless they're protected, and the spam is logged.
     *
     * @param since the date since when the pages to scan have been modified, {@code null} to scan all pages
     * @param profilesOnly {@code true} to only scan the user profiles
     * @return the scan job
     * @throws AntiSpamException if the current author doesn't have Programming Rights or the job cannot be started
     * @since 1.14.0
     */
    @Unstable
    @Programming
    public Job scan(Date since, boolean profilesOnly) throws AntiSpamException
    {
        checkForProgrammingRights();
        return executeScan(createScanRequest(since, profilesOnly));
    }

    private SpamScanRequest createScanRequest(Date since, boolean profilesOnly)
    {
        SpamScanRequest request = new SpamScanRequest();
        request.setSince(since);
        request.setProfilesOnly(profilesOnly);
        request.setVerbose(true);
        return request;
    }

    private Job executeScan(SpamScanRequest request) throws AntiSpamException
    {
        return startJob(SpamScanRequest.JOB_TYPE, request, "Failed to start the spam scan job");
    }

    /**
     * Search for spam with keywords in a job, without disabling nor logging anything: the pages matching them, with
     * their last author, are then given by {@link #getKeywordMatches()}, so that an administrator can choose which
     * authors to delete. Unlike a scan, the pages of the disabled users are searched too, since their spam is still
     * there.
     *
     * @param keywords the keywords to search, written as in the spam keywords page (one regular expression per line,
     *        the empty lines and the lines starting with {@code #} being ignored), {@code null} or blank to search the
     *        spam keywords of the wiki of each page
     * @param since the date since when the pages to search have been modified, {@code null} to search all pages
     * @param profilesOnly {@code true} to only search the user profiles
     * @return the search job, or {@code null} when another search is running (only one runs at a time)
     * @throws AntiSpamException if the current author doesn't have Programming Rights or the job cannot be started
     * @since 1.14.0
     */
    @Unstable
    @Programming
    public Job findSpam(String keywords, Date since, boolean profilesOnly) throws AntiSpamException
    {
        checkForProgrammingRights();
        SpamScanRequest request = createScanRequest(since, profilesOnly);
        if (StringUtils.isBlank(keywords)) {
            request.setAllKeywords(true);
        } else {
            request.setTestedKeywords(keywords);
        }
        // Searches have their own identifier, so that the scans don't replace the pages found.
        request.setId(Collections.singletonList(SpamScanRequest.SEARCH_JOB_ID));
        return startNewJob(SpamScanRequest.JOB_TYPE, request, "Failed to start the search for spam");
    }

    /**
     * @return the pages found by the current or last search for spam (see {@link #findSpam(String, Date, boolean)}),
     *         an empty list if there's none or if the current author doesn't have Programming Rights
     * @since 1.14.0
     */
    @Unstable
    @Programming
    public List<KeywordMatch> getKeywordMatches()
    {
        JobStatus status = getLastJobStatus(SpamScanRequest.SEARCH_JOB_ID);
        return status instanceof SpamScanJobStatus scanStatus ? scanStatus.getKeywordMatches()
            : Collections.emptyList();
    }

    /**
     * @return the status of the current or last spam scan job, or {@code null} if none or if the current author
     *         doesn't have Programming Rights
     * @since 1.14.0
     */
    @Unstable
    @Programming
    public JobStatus getCurrentScanJobStatus()
    {
        return getLastJobStatus(SpamScanRequest.JOB_TYPE);
    }

    /**
     * @return the status of the current or last search for spam (see {@link #findSpam(String, Date, boolean)}), or
     *         {@code null} if none or if the current author doesn't have Programming Rights
     * @since 1.14.0
     */
    @Unstable
    @Programming
    public JobStatus getCurrentSearchJobStatus()
    {
        return getLastJobStatus(SpamScanRequest.SEARCH_JOB_ID);
    }

    /**
     * Delete the users disabled as spammers whose only contribution is their own profile (for good, with their
     * profile history and events) and the users who haven't contributed (to the recycle bin), for longer than
     * configured. This is done every day by a scheduler job.
     *
     * @return the cleanup job
     * @throws AntiSpamException when the current author doesn't have Programming Rights or the job cannot be started
     * @since 1.14.0
     */
    @Unstable
    @Programming
    public Job cleanUp() throws AntiSpamException
    {
        checkForProgrammingRights();
        return startJob(SpamCleanupRequest.JOB_TYPE, new SpamCleanupRequest(),
            "Failed to start the user cleanup job");
    }

    /**
     * @return the status of the running cleanup job, or of the last one, {@code null} if there's none or if the
     *     current author doesn't have Programming Rights
     * @since 1.14.0
     */
    @Unstable
    @Programming
    public JobStatus getCurrentCleanupJobStatus()
    {
        return getLastJobStatus(SpamCleanupRequest.JOB_TYPE);
    }

    /**
     * Purge spammers in a background job, one after the other: their changes to the pages that nobody else changed
     * after them, their profile with its history, and their events, in all the wikis (see
     * {@link SpamCleaner#purgeAuthor(DocumentReference)}). The protected users are left untouched. This cannot be
     * undone.
     *
     * @param authorReferences the references to the spammers to purge
     * @return the purge job, or {@code null} when another purge job is running (only one runs at a time)
     * @throws AntiSpamException when the current author doesn't have Programming Rights or the job cannot be started
     * @since 1.14.0
     */
    @Unstable
    @Programming
    public Job purgeAuthors(List<DocumentReference> authorReferences) throws AntiSpamException
    {
        return purgeAuthors(authorReferences, null);
    }

    /**
     * Purge spammers in a background job, as {@link #purgeAuthors(List)} does, and record each deletion in the spam log,
     * as spam confirmed by the current user.
     *
     * @param authorReferences the references to the spammers to purge
     * @param loggedMatches the spam of each spammer, recorded in the spam log: the text matching each spam keyword
     *            (see {@link SpamLogEntry#getMatchedContent()}), none when the spammers have been chosen by looking at
     *            their changes; {@code null} to record nothing
     * @return the purge job, or {@code null} when another purge job is running (only one runs at a time)
     * @throws AntiSpamException when the current author doesn't have Programming Rights or the job cannot be started
     * @since 1.14.0
     */
    @Unstable
    @Programming
    public Job purgeAuthors(List<DocumentReference> authorReferences,
        Map<DocumentReference, Map<String, String>> loggedMatches) throws AntiSpamException
    {
        checkForProgrammingRights();
        PurgeAuthorsRequest request = new PurgeAuthorsRequest();
        request.setAuthorReferences(new ArrayList<>(authorReferences));
        if (loggedMatches != null) {
            request.setLoggedMatches(new HashMap<>(loggedMatches));
            request.setReviewerReference(this.contextProvider.get().getUserReference());
        }
        request.setVerbose(true);
        return startNewJob(PurgeAuthorsRequest.JOB_TYPE, request, "Failed to start the purge job");
    }

    /**
     * @return the status of the running purge job, or of the last one, {@code null} if there's none or if the current
     *     author doesn't have Programming Rights
     * @since 1.14.0
     */
    @Unstable
    @Programming
    public JobStatus getCurrentPurgeJobStatus()
    {
        return getLastJobStatus(PurgeAuthorsRequest.JOB_TYPE);
    }

    /**
     * Start a job, unless a job of the same type is already running on the current node, so that a page submitted
     * twice doesn't start two jobs.
     */
    private synchronized Job startJob(String jobType, Request request, String errorMessage)
        throws AntiSpamException
    {
        Job job = this.jobExecutor.getJob(Collections.singletonList(jobType));
        if (job == null || job.getStatus().getState() == JobStatus.State.FINISHED) {
            try {
                job = this.jobExecutor.execute(jobType, request);
            } catch (Exception e) {
                throw new AntiSpamException(errorMessage, e);
            }
        }
        return job;
    }

    /**
     * Start a job, unless another job of the same type is running: unlike {@link #startJob(String, Request, String)},
     * the caller knows whether the job it asked for runs.
     *
     * @return the job started, {@code null} if another job of the same type is running
     */
    private synchronized Job startNewJob(String jobType, Request request, String errorMessage)
        throws AntiSpamException
    {
        Job runningJob = this.jobExecutor.getJob(request.getId());
        if (runningJob != null && runningJob.getStatus().getState() != JobStatus.State.FINISHED) {
            return null;
        }
        try {
            return this.jobExecutor.execute(jobType, request);
        } catch (Exception e) {
            throw new AntiSpamException(errorMessage, e);
        }
    }

    private JobStatus getLastJobStatus(String id)
    {
        if (!hasProgrammingRights()) {
            return null;
        }
        List<String> jobId = Collections.singletonList(id);
        Job job = this.jobExecutor.getJob(jobId);
        // The executor only knows the running jobs, the status of the last one being stored once it's finished.
        return job == null ? this.jobStatusStore.getJobStatus(jobId) : job.getStatus();
    }

    private void checkForProgrammingRights() throws AntiSpamException
    {
        if (!hasProgrammingRights()) {
            throw new AntiSpamException("You need Programming Rights to access this api");
        }
    }

    private boolean hasProgrammingRights()
    {
        return this.authorizationManager.hasAccess(Right.PROGRAM);
    }
}
