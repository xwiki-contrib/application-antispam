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
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.stream.Stream;

import javax.inject.Named;
import javax.inject.Provider;

import org.apache.solr.client.solrj.response.QueryResponse;
import org.apache.solr.common.SolrDocument;
import org.apache.solr.common.SolrDocumentList;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.xwiki.component.manager.ComponentManager;
import org.xwiki.contrib.antispam.AuthorChanges;
import org.xwiki.contrib.antispam.SpamCheckerProtectionManager;
import org.xwiki.contrib.antispam.UserTrustManager;
import org.xwiki.eventstream.Event;
import org.xwiki.eventstream.EventSearchResult;
import org.xwiki.eventstream.EventStore;
import org.xwiki.eventstream.query.SimpleEventQuery;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.DocumentReferenceResolver;
import org.xwiki.model.reference.EntityReferenceSerializer;
import org.xwiki.model.reference.WikiReference;
import org.xwiki.query.Query;
import org.xwiki.query.QueryException;
import org.xwiki.query.QueryManager;
import org.xwiki.search.solr.internal.api.FieldUtils;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;
import org.xwiki.user.group.GroupManager;
import org.xwiki.wiki.descriptor.WikiDescriptor;
import org.xwiki.wiki.descriptor.WikiDescriptorManager;

import com.xpn.xwiki.XWiki;
import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.criteria.api.XWikiCriteriaService;
import com.xpn.xwiki.doc.XWikiDocument;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link DefaultSpamCleaner}.
 *
 * @version $Id$
 */
@ComponentTest
class DefaultSpamCleanerTest
{
    private static final long DAY = 24L * 60 * 60 * 1000;

    private static final DocumentReference INACTIVE_REFERENCE = new DocumentReference("xwiki", "XWiki", "Inactive");

    private static final DocumentReference CONTRIBUTOR_REFERENCE =
        new DocumentReference("xwiki", "XWiki", "Contributor");

    private static final DocumentReference PROTECTED_REFERENCE = new DocumentReference("xwiki", "XWiki", "Protected");

    private static final DocumentReference OWNER_REFERENCE = new DocumentReference("xwiki", "XWiki", "Owner");

    @InjectMockComponents
    private DefaultSpamCleaner cleaner;

    @MockComponent
    private QueryManager queryManager;

    @MockComponent
    @Named("user")
    private DocumentReferenceResolver<String> userReferenceResolver;

    @MockComponent
    private UserTrustManager userTrustManager;

    @MockComponent
    private SpamCheckerProtectionManager protectionManager;

    @MockComponent
    private WikiDescriptorManager wikiDescriptorManager;

    @MockComponent
    private SpamCheckerModel model;

    @MockComponent
    private Provider<XWikiContext> contextProvider;

    @MockComponent
    @Named("context")
    private Provider<ComponentManager> contextComponentManagerProvider;

    @MockComponent
    private EventStore eventStore;

    @MockComponent
    private GroupManager groupManager;

    @MockComponent
    @Named("current")
    private DocumentReferenceResolver<String> currentReferenceResolver;

    @MockComponent
    private EntityReferenceSerializer<String> serializer;

    @MockComponent
    @Named("compactwiki")
    private EntityReferenceSerializer<String> compactWikiSerializer;

    @MockComponent
    @Named("local")
    private EntityReferenceSerializer<String> localSerializer;

    private Query query;

    /**
     * The pages holding revisions of the spammer, with their locale, by wiki, in the order of the database.
     */
    private final Map<String, List<Object[]>> revisions = new HashMap<>();

    /**
     * The pages that someone else changed after the spammer, by wiki.
     */
    private final Map<String, Set<String>> changedAfterwards = new HashMap<>();

    /**
     * The pages holding revisions of other users than the author, by wiki.
     */
    private final Map<String, Set<String>> otherAuthors = new HashMap<>();

    private final List<List<String>> boundAuthors = new ArrayList<>();

    @BeforeEach
    void setUp() throws Exception
    {
        this.query = mock(Query.class);
        when(this.queryManager.createQuery(any(), eq(Query.XWQL))).thenReturn(this.query);
        when(this.queryManager.createQuery(startsWith("select distinct doc.fullName, doc.language from XWikiDocument"),
            eq(Query.HQL))).then(invocation -> mockRevisionQuery(null));
        when(this.queryManager.createQuery(contains("other.date >= rcs.date"), eq(Query.HQL)))
            .then(invocation -> mockRevisionQuery(this.changedAfterwards));
        when(this.queryManager.createQuery(contains("XWikiRCSNodeInfo other where other.id.docId"), eq(Query.HQL)))
            .then(invocation -> mockRevisionQuery(this.otherAuthors));
        when(this.wikiDescriptorManager.getAllIds()).thenReturn(List.of("xwiki", "subwiki"));
        // The pages are in the Main space, unless their full name says otherwise.
        when(this.currentReferenceResolver.resolve(any(), any())).then(invocation -> {
            String[] fullName = invocation.<String>getArgument(0).split("\\.");
            return new DocumentReference(invocation.<WikiReference>getArgument(1).getName(),
                fullName.length > 1 ? fullName[0] : "Main", fullName[fullName.length - 1]);
        });
        when(this.serializer.serialize(INACTIVE_REFERENCE)).thenReturn("xwiki:XWiki.Inactive");
        when(this.compactWikiSerializer.serialize(INACTIVE_REFERENCE, INACTIVE_REFERENCE)).thenReturn("XWiki.Inactive");
        when(this.eventStore.search(any())).then(invocation -> emptyEventSearchResult());
        for (DocumentReference reference : List.of(INACTIVE_REFERENCE, CONTRIBUTOR_REFERENCE, PROTECTED_REFERENCE,
            OWNER_REFERENCE))
        {
            when(this.userReferenceResolver.resolve("XWiki." + reference.getName())).thenReturn(reference);
        }
        when(this.userReferenceResolver.resolve("xwiki:XWiki.Owner")).thenReturn(OWNER_REFERENCE);
        WikiDescriptor descriptor = mock(WikiDescriptor.class);
        when(descriptor.getOwnerId()).thenReturn("xwiki:XWiki.Owner");
        when(this.wikiDescriptorManager.getAll()).thenReturn(List.of(descriptor));
        when(this.userTrustManager.hasContributed(CONTRIBUTOR_REFERENCE, 1)).thenReturn(true);
        when(this.protectionManager.isProtectedUser(PROTECTED_REFERENCE, null)).thenReturn(true);
        when(this.localSerializer.serialize(any())).then(invocation -> {
            DocumentReference reference = invocation.getArgument(0);
            return reference.getLastSpaceReference().getName() + '.' + reference.getName();
        });
    }

    @Test
    void getKnownUserReferences() throws Exception
    {
        // The configuration lists can't be modified.
        when(this.model.getKnownUsers()).thenReturn(List.of("XWiki.Contributor"));
        when(this.model.getKnownGroups()).thenReturn(List.of("XWiki.KnownGroup"));
        DocumentReference superadmin = new DocumentReference("xwiki", "XWiki", "superadmin");
        when(this.userReferenceResolver.resolve("xwiki:XWiki.superadmin")).thenReturn(superadmin);
        DocumentReference knownGroup = new DocumentReference("xwiki", "XWiki", "KnownGroup");
        when(this.userReferenceResolver.resolve("XWiki.KnownGroup")).thenReturn(knownGroup);
        DocumentReference adminGroup = new DocumentReference("xwiki", "XWiki", "XWikiAdminGroup");
        when(this.userReferenceResolver.resolve("xwiki:XWiki.XWikiAdminGroup")).thenReturn(adminGroup);
        when(this.groupManager.getMembers(knownGroup, true)).thenReturn(List.of(PROTECTED_REFERENCE));
        when(this.groupManager.getMembers(adminGroup, true)).thenReturn(List.of(OWNER_REFERENCE));

        assertEquals(Set.of(CONTRIBUTOR_REFERENCE, superadmin, PROTECTED_REFERENCE, OWNER_REFERENCE),
            this.cleaner.getKnownUserReferences());
    }

    @Test
    void getInactiveAuthors() throws Exception
    {
        when(this.query.execute()).thenReturn(List.of("XWiki.Owner", "XWiki.Contributor", "XWiki.Protected",
            "XWiki.Inactive"));
        long before = System.currentTimeMillis();

        assertEquals(List.of(INACTIVE_REFERENCE), this.cleaner.getInactiveAuthors(30, true, 10));

        // The users whose profile hasn't been modified for 30 days, whatever the day of the month.
        ArgumentCaptor<Date> dateCaptor = ArgumentCaptor.forClass(Date.class);
        verify(this.query).bindValue(eq("date"), dateCaptor.capture());
        long date = dateCaptor.getValue().getTime();
        // Allow one hour for a daylight saving time change during the last 30 days.
        assertTrue(Math.abs(date - (before - 30 * DAY)) <= DAY / 24 + 1000, dateCaptor.getValue().toString());
    }

    @Test
    void getInactiveAuthorsReturnsAtMostTheGivenNumberOfUsers() throws Exception
    {
        when(this.query.execute()).thenReturn(List.of("XWiki.Inactive", "XWiki.Protected", "XWiki.Contributor"));
        when(this.protectionManager.isProtectedUser(PROTECTED_REFERENCE, null)).thenReturn(false);
        when(this.userTrustManager.hasContributed(CONTRIBUTOR_REFERENCE, 1)).thenReturn(false);

        assertEquals(List.of(INACTIVE_REFERENCE, PROTECTED_REFERENCE), this.cleaner.getInactiveAuthors(30, true, 2));
    }

    @Test
    void getDisabledSpammers() throws Exception
    {
        mockMainWiki();
        DocumentReference subwikiSpammer = new DocumentReference("subwiki", "XWiki", "Spammer");
        when(this.userReferenceResolver.resolve("subwiki:XWiki.Spammer")).thenReturn(subwikiSpammer);
        when(this.model.getDisabledUsers())
            .thenReturn(List.of("XWiki.Protected", "XWiki.Inactive", "subwiki:XWiki.Spammer"));
        // A user of the main wiki with the same name as the spammer of the subwiki, and a user whose name differs from
        // a listed spammer by its case only, which a database ignoring the case returns: neither is a listed spammer.
        when(this.userReferenceResolver.resolve("XWiki.Spammer"))
            .thenReturn(new DocumentReference("xwiki", "XWiki", "Spammer"));
        when(this.userReferenceResolver.resolve("XWiki.inactive"))
            .thenReturn(new DocumentReference("xwiki", "XWiki", "inactive"));
        when(this.query.execute())
            .thenReturn(List.of("XWiki.Inactive", "XWiki.Protected", "XWiki.Spammer", "XWiki.inactive"));
        long before = System.currentTimeMillis();

        assertEquals(List.of(INACTIVE_REFERENCE), this.cleaner.getDisabledSpammers(30));

        // The users still disabled whose profile hasn't been modified for 30 days, among the users listed as spammers:
        // not among all the disabled users, who can be many more. A protected user isn't returned.
        ArgumentCaptor<Date> dateCaptor = ArgumentCaptor.forClass(Date.class);
        verify(this.query).bindValue(eq("date"), dateCaptor.capture());
        long date = dateCaptor.getValue().getTime();
        assertTrue(date >= before - 30 * DAY && date <= System.currentTimeMillis() - 30 * DAY,
            dateCaptor.getValue().toString());
        verify(this.query).bindValue("names", List.of("XWiki.Inactive", "XWiki.Protected", "XWiki.Spammer"));
        verify(this.query).setWiki("xwiki");
        verify(this.queryManager).createQuery(contains("doc.fullName in (:names)"), eq(Query.XWQL));
    }

    @Test
    void countDisabledSpammers() throws Exception
    {
        mockMainWiki();
        when(this.model.getDisabledUsers()).thenReturn(List.of("XWiki.Inactive", "XWiki.Protected"));
        when(this.query.execute()).thenReturn(List.of("XWiki.Inactive", "XWiki.Protected"));

        // The protected users are counted: checking the rights and groups of each user is what made the home page
        // too slow on a wiki that disabled many spammers.
        assertEquals(2, this.cleaner.countDisabledSpammers(30));

        verifyNoInteractions(this.protectionManager);
    }

    @Test
    void getDisabledSpammersByBatches() throws Exception
    {
        mockMainWiki();
        List<String> spammers = new ArrayList<>();
        for (int i = 0; i < 1200; i++) {
            String spammer = String.format("XWiki.Spammer%04d", i);
            spammers.add(spammer);
            when(this.userReferenceResolver.resolve(spammer))
                .thenReturn(new DocumentReference("xwiki", "XWiki", spammer.substring(6)));
        }
        when(this.model.getDisabledUsers()).thenReturn(spammers);
        List<List<String>> boundNames = new ArrayList<>();
        when(this.query.bindValue(eq("names"), any())).then(invocation -> {
            boundNames.add(new ArrayList<>(invocation.<List<String>>getArgument(1)));
            return this.query;
        });
        when(this.query.execute()).then(invocation -> boundNames.get(boundNames.size() - 1));

        assertEquals(1200, this.cleaner.countDisabledSpammers(30));

        // A database limits the number of parameters of a query.
        assertEquals(List.of(500, 500, 200), boundNames.stream().map(List::size).toList());
        assertEquals(spammers, boundNames.stream().flatMap(List::stream).toList());
    }

    @Test
    void getDisabledSpammersWhenNoSpammerIsDisabled() throws Exception
    {
        assertTrue(this.cleaner.getDisabledSpammers(30).isEmpty());

        verify(this.queryManager, never()).createQuery(any(), any());
    }

    @Test
    void purgeAuthor() throws Exception
    {
        XWikiDocument profile = mockXWiki(INACTIVE_REFERENCE);
        // Solr only finds the profile of the spammer, which is deleted with the user.
        mockDocumentsForAuthor(INACTIVE_REFERENCE);
        Event event = mock(Event.class);
        EventSearchResult batch = mock(EventSearchResult.class);
        when(batch.stream()).thenReturn(Stream.of(event));
        // The events are searched to find the pages of the spammer, then deleted by batches until there's none left.
        EventSearchResult noEvent = emptyEventSearchResult();
        EventSearchResult noEventLeft = emptyEventSearchResult();
        when(this.eventStore.search(any())).thenReturn(noEvent, batch, noEventLeft);
        when(this.eventStore.deleteEvent(event)).thenReturn(CompletableFuture.completedFuture(Optional.of(event)));

        assertTrue(this.cleaner.purgeAuthor(INACTIVE_REFERENCE));

        // Deleted for good, not to the recycle bin, which would keep the spam in the history of the profile.
        XWikiContext xcontext = this.contextProvider.get();
        verify(xcontext.getWiki()).deleteAllDocuments(profile, false, xcontext);
        verify(this.eventStore).deleteEvent(event);
        verify(this.model).removeDisabledUsers(List.of(INACTIVE_REFERENCE));
    }

    @Test
    void purgeAuthorLeavesTheProtectedUsersUntouched() throws Exception
    {
        assertFalse(this.cleaner.purgeAuthor(PROTECTED_REFERENCE));

        verify(this.contextProvider, never()).get();
        verify(this.eventStore, never()).search(any());
        verify(this.model, never()).removeDisabledUsers(any());
    }

    @Test
    void hasContributedOutsideProfile() throws Exception
    {
        mockXWiki(INACTIVE_REFERENCE);
        XWikiContext xcontext = this.contextProvider.get();
        mockDocumentsForAuthor(INACTIVE_REFERENCE);
        addRevision("xwiki", "XWiki.Inactive", "");

        // Only their own profile.
        assertFalse(this.cleaner.hasContributedOutsideProfile(INACTIVE_REFERENCE));

        // According to their page changes in the event stream, outside their profile.
        DocumentReference pageReference = new DocumentReference("xwiki", "Main", "Page");
        when(xcontext.getWiki().exists(pageReference, xcontext)).thenReturn(true);
        when(this.eventStore.search(pageChangesOutsideProfile()))
            .then(invocation -> eventSearchResult(1, pageReference));
        assertTrue(this.cleaner.hasContributedOutsideProfile(INACTIVE_REFERENCE));

        // According to their revisions, when the events are missing, even when their profile comes first.
        when(this.eventStore.search(any())).then(invocation -> emptyEventSearchResult());
        addRevision("xwiki", "Page", "");
        assertTrue(this.cleaner.hasContributedOutsideProfile(INACTIVE_REFERENCE));
    }

    @Test
    void hasContributedOutsideProfileIgnoresTheEventsOfDeletedPages() throws Exception
    {
        mockXWiki(INACTIVE_REFERENCE);
        XWikiContext xcontext = this.contextProvider.get();
        mockDocumentsForAuthor(INACTIVE_REFERENCE);
        addRevision("xwiki", "XWiki.Inactive", "");
        // A page saved as the user, deleted since: the spam log of the versions of the application before 1.14.
        DocumentReference logsReference = new DocumentReference("xwiki", "AntiSpam", "Logs");
        XWikiDocument logs = mock(XWikiDocument.class);
        when(logs.isNew()).thenReturn(true);
        when(xcontext.getWiki().getDocument(logsReference, xcontext)).thenReturn(logs);
        // The trust given to the users still counts the events of this page.
        when(this.userTrustManager.hasContributed(INACTIVE_REFERENCE, 1)).thenReturn(true);
        when(this.eventStore.search(pageChangesOutsideProfile()))
            .then(invocation -> eventSearchResult(2, logsReference, logsReference));

        assertFalse(this.cleaner.hasContributedOutsideProfile(INACTIVE_REFERENCE));
        // The page is checked once, whatever the number of its events.
        verify(xcontext.getWiki(), times(1)).exists(logsReference, xcontext);

        // The pages of the events that aren't checked may still exist.
        when(this.eventStore.search(pageChangesOutsideProfile()))
            .then(invocation -> eventSearchResult(101, logsReference));

        assertTrue(this.cleaner.hasContributedOutsideProfile(INACTIVE_REFERENCE));
    }

    @Test
    void getChanges() throws Exception
    {
        mockXWiki(INACTIVE_REFERENCE);
        XWikiContext xcontext = this.contextProvider.get();
        XWiki xwiki = xcontext.getWiki();
        // Their revisions, in all the wikis.
        addRevision("xwiki", "Clean", "");
        addRevision("xwiki", "Shared", "");
        addRevision("subwiki", "Sub", "");
        // Someone else changed a page after them.
        this.changedAfterwards.put("xwiki", Set.of("Shared"));
        // They changed a translation, whose revisions are cleaned by hand.
        addRevision("xwiki", "Translated", "fr");
        // Someone else changed a page before them: it's reverted, not deleted.
        addRevision("xwiki", "Reverted", "");
        this.otherAuthors.put("xwiki", Set.of("Shared", "Reverted"));
        // Pages found without their revisions (e.g. deleted): only cleanable when they changed them last.
        DocumentReference lastChangedReference = new DocumentReference("xwiki", "Main", "LastChanged");
        DocumentReference otherReference = new DocumentReference("xwiki", "Main", "ChangedByOther");
        DocumentReference eventReference = new DocumentReference("xwiki", "Main", "Event");
        mockDocument(xwiki, xcontext, lastChangedReference, INACTIVE_REFERENCE);
        mockDocument(xwiki, xcontext, otherReference, CONTRIBUTOR_REFERENCE);
        mockDocument(xwiki, xcontext, eventReference, INACTIVE_REFERENCE);
        // The last change of the page found by its event isn't their only revision: it's reverted.
        XWikiCriteriaService criteriaService = mock(XWikiCriteriaService.class, RETURNS_DEEP_STUBS);
        when(xwiki.getCriteriaService(xcontext)).thenReturn(criteriaService);
        when(xwiki.getDocument(eventReference, xcontext).getRevisions(any(), eq(xcontext)))
            .thenReturn(List.of("1.1", "2.1"));
        mockDocumentsForAuthor(INACTIVE_REFERENCE, lastChangedReference, otherReference);
        Event event = mock(Event.class);
        when(event.getDocument()).thenReturn(eventReference);
        EventSearchResult events = mock(EventSearchResult.class);
        when(events.stream()).thenReturn(Stream.of(event));
        when(this.eventStore.search(any())).thenReturn(events);

        AuthorChanges changes = this.cleaner.getChanges(INACTIVE_REFERENCE, 500);

        DocumentReference revertedReference = new DocumentReference("xwiki", "Main", "Reverted");
        assertEquals(Set.of(new DocumentReference("xwiki", "Main", "Clean"), new DocumentReference("subwiki", "Main",
            "Sub"), revertedReference, lastChangedReference, eventReference), changes.getCleanableDocuments());
        // The pages holding only their changes are deleted, the others are reverted.
        assertEquals(Set.of(new DocumentReference("xwiki", "Main", "Clean"), new DocumentReference("subwiki", "Main",
            "Sub"), lastChangedReference), changes.getDeletableDocuments());
        assertEquals(Set.of(revertedReference, eventReference), changes.getRevertableDocuments());
        assertFalse(changes.isLimitReached());
        assertEquals(Set.of(new DocumentReference("xwiki", "Main", "Shared"),
            new DocumentReference("xwiki", "Main", "Translated"), otherReference),
            changes.getDocumentsChangedAfterwards());
        // The revision authors are serialized relatively to the wiki of the page.
        assertTrue(this.boundAuthors.contains(List.of("xwiki:XWiki.Inactive", "XWiki.Inactive")));
        assertTrue(this.boundAuthors.contains(List.of("xwiki:XWiki.Inactive")));
    }

    @Test
    void getChangesWithALimitDoesNotTakeTheChangedPagesForCleanable() throws Exception
    {
        mockXWiki(INACTIVE_REFERENCE);
        mockDocumentsForAuthor();
        addRevision("xwiki", "First", "");
        addRevision("xwiki", "Second", "");
        this.changedAfterwards.put("xwiki", Set.of("First", "Second"));

        AuthorChanges changes = this.cleaner.getChanges(INACTIVE_REFERENCE, 1);

        // Both pages have been changed by someone else, even if only one of them is returned.
        assertTrue(changes.getCleanableDocuments().isEmpty());
        assertEquals(1, changes.getDocumentsChangedAfterwards().size());
        // The other page isn't listed.
        assertTrue(changes.isLimitReached());
    }

    @Test
    void getChangesReportsTheLimitWhenTheProfileTakesAResult() throws Exception
    {
        mockXWiki(INACTIVE_REFERENCE);
        mockDocumentsForAuthor();
        // Their profile and a page fill the revisions looked for, one more than asked, so a third page is left out.
        addRevision("xwiki", "XWiki.Inactive", "");
        addRevision("xwiki", "Listed", "");
        addRevision("xwiki", "LeftOut", "");

        AuthorChanges changes = this.cleaner.getChanges(INACTIVE_REFERENCE, 1);

        assertEquals(Set.of(new DocumentReference("xwiki", "Main", "Listed")), changes.getCleanableDocuments());
        assertTrue(changes.isLimitReached());
    }

    @Test
    void getChangesReportsTheLimitWhenTranslationsTakeResults() throws Exception
    {
        mockXWiki(INACTIVE_REFERENCE);
        mockDocumentsForAuthor();
        // A page and its translation fill the revisions looked for: the next page is left out.
        addRevision("xwiki", "Translated", "fr");
        addRevision("xwiki", "Translated", "");
        addRevision("xwiki", "Listed", "");
        addRevision("xwiki", "LeftOut", "");

        AuthorChanges changes = this.cleaner.getChanges(INACTIVE_REFERENCE, 2);

        assertEquals(Set.of(new DocumentReference("xwiki", "Main", "Listed")), changes.getCleanableDocuments());
        assertEquals(Set.of(new DocumentReference("xwiki", "Main", "Translated")),
            changes.getDocumentsChangedAfterwards());
        assertTrue(changes.isLimitReached());
    }

    @Test
    void getChangesWithoutLimit() throws Exception
    {
        assertTrue(this.cleaner.getChanges(INACTIVE_REFERENCE, 0).isEmpty());

        verify(this.queryManager, never()).createQuery(any(), any());
    }

    @Test
    void purgeAuthorOnlyCleansThePagesNobodyChangedAfterwards() throws Exception
    {
        XWikiDocument profile = mockXWiki(INACTIVE_REFERENCE);
        when(profile.isNew()).thenReturn(true);
        mockDocumentsForAuthor();
        addRevision("xwiki", "Clean", "");
        addRevision("xwiki", "Shared", "");
        this.changedAfterwards.put("xwiki", Set.of("Shared"));
        XWikiContext xcontext = this.contextProvider.get();
        XWiki xwiki = xcontext.getWiki();
        DocumentReference cleanReference = new DocumentReference("xwiki", "Main", "Clean");
        DocumentReference sharedReference = new DocumentReference("xwiki", "Main", "Shared");
        // A page with a single revision, of the spammer: deleted.
        XWikiDocument cleanDocument = mock(XWikiDocument.class);
        when(xwiki.getDocument(cleanReference, xcontext)).thenReturn(cleanDocument);
        when(cleanDocument.getAuthorReference()).thenReturn(INACTIVE_REFERENCE);
        XWikiCriteriaService criteriaService = mock(XWikiCriteriaService.class, RETURNS_DEEP_STUBS);
        when(xwiki.getCriteriaService(xcontext)).thenReturn(criteriaService);

        assertTrue(this.cleaner.purgeAuthor(INACTIVE_REFERENCE));

        verify(xwiki).deleteAllDocuments(cleanDocument, false, xcontext);
        verify(xwiki, never()).getDocument(sharedReference, xcontext);
    }

    private void addRevision(String wiki, String fullName, String locale)
    {
        this.revisions.computeIfAbsent(wiki, key -> new ArrayList<>()).add(new Object[] { fullName, locale });
    }

    private void mockMainWiki()
    {
        XWikiContext xcontext = mock(XWikiContext.class);
        when(this.contextProvider.get()).thenReturn(xcontext);
        when(xcontext.getMainXWiki()).thenReturn("xwiki");
    }

    /**
     * A query on the revisions, answering from {@link #revisions}, or from the given pages by wiki (e.g.
     * {@link #changedAfterwards}), honoring the wiki, the limit and the pages it's given.
     */
    private Query mockRevisionQuery(Map<String, Set<String>> pagesByWiki) throws QueryException
    {
        Query revisionQuery = mock(Query.class);
        String[] wiki = new String[1];
        int[] limit = { -1 };
        List<Object> pages = new ArrayList<>();
        when(revisionQuery.setWiki(any())).then(invocation -> {
            wiki[0] = invocation.getArgument(0);
            return revisionQuery;
        });
        when(revisionQuery.setLimit(anyInt())).then(invocation -> {
            limit[0] = invocation.getArgument(0);
            return revisionQuery;
        });
        when(revisionQuery.bindValue(any(String.class), any())).then(invocation -> {
            if ("pages".equals(invocation.getArgument(0))) {
                pages.addAll(invocation.getArgument(1));
            } else {
                this.boundAuthors.add(invocation.getArgument(1));
            }
            return revisionQuery;
        });
        when(revisionQuery.execute()).then(invocation -> {
            Stream<Object> results;
            if (pagesByWiki != null) {
                results = pages.stream().filter(pagesByWiki.getOrDefault(wiki[0], Set.of())::contains);
            } else {
                results = this.revisions.getOrDefault(wiki[0], List.of()).stream().map(Object.class::cast);
            }
            return results.limit(limit[0] < 0 ? Long.MAX_VALUE : limit[0]).toList();
        });
        return revisionQuery;
    }

    private void mockDocument(XWiki xwiki, XWikiContext xcontext, DocumentReference reference,
        DocumentReference authorReference) throws Exception
    {
        XWikiDocument document = mock(XWikiDocument.class);
        when(document.getAuthorReference()).thenReturn(authorReference);
        when(xwiki.getDocument(reference, xcontext)).thenReturn(document);
    }

    /**
     * @return the query of the page changes of the inactive user outside their profile
     */
    private SimpleEventQuery pageChangesOutsideProfile()
    {
        SimpleEventQuery eventQuery = new SimpleEventQuery(0, 100);
        eventQuery.eq(Event.FIELD_APPLICATION, "xwiki");
        eventQuery.in(Event.FIELD_TYPE, "create", "update", "delete");
        eventQuery.eq(Event.FIELD_USER, "xwiki:XWiki.Inactive");
        eventQuery.not().eq(Event.FIELD_DOCUMENT, "xwiki:XWiki.Inactive");
        return eventQuery;
    }

    private EventSearchResult eventSearchResult(long totalHits, DocumentReference... documentReferences)
    {
        List<Event> events = new ArrayList<>();
        for (DocumentReference documentReference : documentReferences) {
            Event event = mock(Event.class);
            when(event.getDocument()).thenReturn(documentReference);
            events.add(event);
        }
        EventSearchResult result = mock(EventSearchResult.class);
        when(result.stream()).then(invocation -> events.stream());
        when(result.getTotalHits()).thenReturn(totalHits);
        return result;
    }

    private EventSearchResult emptyEventSearchResult()
    {
        EventSearchResult result = mock(EventSearchResult.class);
        when(result.stream()).thenReturn(Stream.empty());
        return result;
    }

    private XWikiDocument mockXWiki(DocumentReference userReference) throws Exception
    {
        XWikiContext xcontext = mock(XWikiContext.class);
        when(this.contextProvider.get()).thenReturn(xcontext);
        XWiki xwiki = mock(XWiki.class);
        when(xcontext.getWiki()).thenReturn(xwiki);
        XWikiDocument profile = mock(XWikiDocument.class);
        when(xwiki.getDocument(userReference, xcontext)).thenReturn(profile);
        return profile;
    }

    private void mockDocumentsForAuthor(DocumentReference... references) throws Exception
    {
        SolrDocumentList results = new SolrDocumentList();
        for (DocumentReference reference : references) {
            SolrDocument solrDocument = new SolrDocument();
            solrDocument.setField(FieldUtils.WIKI, reference.getWikiReference().getName());
            solrDocument.setField(FieldUtils.SPACE, reference.getLastSpaceReference().getName());
            solrDocument.setField(FieldUtils.NAME, reference.getName());
            results.add(solrDocument);
        }
        QueryResponse response = mock(QueryResponse.class);
        when(response.getResults()).thenReturn(results);
        Query solrQuery = mock(Query.class);
        when(solrQuery.execute()).thenReturn(List.of(response));
        when(this.queryManager.createQuery(any(), eq("solr"))).thenReturn(solrQuery);
        ComponentManager componentManager = mock(ComponentManager.class);
        when(this.contextComponentManagerProvider.get()).thenReturn(componentManager);
    }
}
