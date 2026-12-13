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

import java.util.Date;
import java.util.List;
import java.util.Optional;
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
import org.xwiki.contrib.antispam.SpamCheckerProtectionManager;
import org.xwiki.contrib.antispam.UserTrustManager;
import org.xwiki.eventstream.Event;
import org.xwiki.eventstream.EventSearchResult;
import org.xwiki.eventstream.EventStore;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.DocumentReferenceResolver;
import org.xwiki.query.Query;
import org.xwiki.query.QueryManager;
import org.xwiki.search.solr.internal.api.FieldUtils;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;
import org.xwiki.wiki.descriptor.WikiDescriptor;
import org.xwiki.wiki.descriptor.WikiDescriptorManager;

import com.xpn.xwiki.XWiki;
import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.doc.XWikiDocument;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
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

    private Query query;

    @BeforeEach
    void setUp() throws Exception
    {
        this.query = mock(Query.class);
        when(this.queryManager.createQuery(any(), eq(Query.XWQL))).thenReturn(this.query);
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
        XWikiContext xcontext = mock(XWikiContext.class);
        when(this.contextProvider.get()).thenReturn(xcontext);
        when(xcontext.getMainXWiki()).thenReturn("xwiki");
        when(this.model.getDisabledUsers()).thenReturn(List.of("XWiki.Inactive", "XWiki.Protected"));
        // A user disabled by an admin, i.e. not listed as spammer, and a protected user are not returned.
        when(this.query.execute()).thenReturn(List.of("XWiki.Inactive", "XWiki.Contributor", "XWiki.Protected"));
        long before = System.currentTimeMillis();

        assertEquals(List.of(INACTIVE_REFERENCE), this.cleaner.getDisabledSpammers(30));

        // The users still disabled whose profile hasn't been modified for 30 days.
        ArgumentCaptor<Date> dateCaptor = ArgumentCaptor.forClass(Date.class);
        verify(this.query).bindValue(eq("date"), dateCaptor.capture());
        long date = dateCaptor.getValue().getTime();
        assertTrue(date >= before - 30 * DAY && date <= System.currentTimeMillis() - 30 * DAY,
            dateCaptor.getValue().toString());
        verify(this.query).setWiki("xwiki");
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
        EventSearchResult firstBatch = mock(EventSearchResult.class);
        when(firstBatch.stream()).thenReturn(Stream.of(event));
        EventSearchResult lastBatch = mock(EventSearchResult.class);
        when(lastBatch.stream()).thenReturn(Stream.empty());
        when(this.eventStore.search(any())).thenReturn(firstBatch, lastBatch);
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
        // According to the event stream.
        assertTrue(this.cleaner.hasContributedOutsideProfile(CONTRIBUTOR_REFERENCE));

        // According to the pages the user created or last modified, when the events are missing.
        mockDocumentsForAuthor(INACTIVE_REFERENCE, new DocumentReference("xwiki", "Main", "Page"));
        assertTrue(this.cleaner.hasContributedOutsideProfile(INACTIVE_REFERENCE));

        // Only their own profile.
        mockDocumentsForAuthor(INACTIVE_REFERENCE);
        assertFalse(this.cleaner.hasContributedOutsideProfile(INACTIVE_REFERENCE));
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
