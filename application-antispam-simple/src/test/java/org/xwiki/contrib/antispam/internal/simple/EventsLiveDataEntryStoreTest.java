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
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import jakarta.inject.Provider;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.xwiki.contrib.antispam.SpamCleaner;
import org.xwiki.contrib.antispam.UserTrustManager;
import org.xwiki.eventstream.Event;
import org.xwiki.eventstream.EventSearchResult;
import org.xwiki.eventstream.EventStore;
import org.xwiki.eventstream.query.SimpleEventQuery;
import org.xwiki.eventstream.query.SortableEventQuery.SortClause.Order;
import org.xwiki.livedata.LiveData;
import org.xwiki.livedata.LiveDataException;
import org.xwiki.livedata.LiveDataQuery;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.EntityReference;
import org.xwiki.model.reference.EntityReferenceSerializer;
import org.xwiki.model.reference.WikiReference;
import org.xwiki.security.authorization.ContextualAuthorizationManager;
import org.xwiki.security.authorization.Right;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import com.xpn.xwiki.XWiki;
import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link EventsLiveDataEntryStore}.
 *
 * @version $Id$
 */
@ComponentTest
class EventsLiveDataEntryStoreTest
{
    private static final DocumentReference PAGE_REFERENCE = new DocumentReference("xwiki", "Space", "Page");

    private static final DocumentReference USER_REFERENCE = new DocumentReference("xwiki", "XWiki", "Spammer");

    private static final DocumentReference KNOWN_USER_REFERENCE = new DocumentReference("xwiki", "XWiki", "Known");

    @InjectMockComponents
    private EventsLiveDataEntryStore store;

    @MockComponent
    private EventStore eventStore;

    @MockComponent
    private SpamCleaner cleaner;

    @MockComponent
    private UserTrustManager userTrustManager;

    @MockComponent
    private ContextualAuthorizationManager authorization;

    @MockComponent
    private EntityReferenceSerializer<String> serializer;

    @MockComponent
    private Provider<XWikiContext> contextProvider;

    private XWikiContext xcontext;

    private XWiki xwiki;

    private EventSearchResult result;

    @BeforeEach
    void setUp() throws Exception
    {
        this.xcontext = mock(XWikiContext.class);
        this.xwiki = mock(XWiki.class);
        when(this.contextProvider.get()).thenReturn(this.xcontext);
        when(this.xcontext.getWiki()).thenReturn(this.xwiki);
        when(this.xcontext.getMainXWiki()).thenReturn("xwiki");
        when(this.authorization.hasAccess(Right.ADMIN, new WikiReference("xwiki"))).thenReturn(true);
        when(this.serializer.serialize(PAGE_REFERENCE)).thenReturn("xwiki:Space.Page");
        when(this.serializer.serialize(USER_REFERENCE)).thenReturn("xwiki:XWiki.Spammer");
        this.result = mock(EventSearchResult.class);
        when(this.result.stream()).thenReturn(Stream.empty());
        when(this.eventStore.search(any(SimpleEventQuery.class))).thenReturn(this.result);
    }

    @Test
    void getTheRecentChangesWithTheFiltersOfTheTable() throws Exception
    {
        when(this.cleaner.getKnownUserReferences()).thenReturn(Set.of(KNOWN_USER_REFERENCE));
        LiveDataQuery query = new LiveDataQuery();
        query.setSource(new LiveDataQuery.Source(EventsLiveDataSource.ID));
        query.getSource().setParameter("filterKnownUsers", "true");
        query.getSource().setParameter("filterUserPages", "true");
        query.getSource().setParameter("filterAntispamPages", "false");
        // Only the changes not reviewed yet.
        query.getSource().setParameter("reviewedUpTo", "1700000000000");
        query.setFilters(List.of(
            new LiveDataQuery.Filter("date", "before", "2026-12-14T00:00:00Z"),
            new LiveDataQuery.Filter("author", "contains", "Spammer"),
            new LiveDataQuery.Filter("type", "equals", "create"),
            // An empty filter, as sent while the user is typing.
            new LiveDataQuery.Filter("page", "contains", "")));
        query.setSort(List.of(new LiveDataQuery.SortEntry("author", false)));
        query.setOffset(30L);
        query.setLimit(15);
        when(this.result.getTotalHits()).thenReturn(42L);

        LiveData liveData = this.store.get(query);

        assertEquals(42, liveData.getCount());
        SimpleEventQuery expected = new SimpleEventQuery();
        expected.eq("application", "xwiki");
        expected.not().eq("document", "xwiki:AntiSpam.Code.ReviewState");
        expected.after(new Date(1700000000000L));
        expected.not().eq("space", "XWiki");
        expected.not().in("user", List.of(KNOWN_USER_REFERENCE));
        expected.not().endsWith("user", "XWiki.superadmin");
        expected.open().open().less("date", EventsLiveDataEntryStore.parseDate("2026-12-14T00:00:00Z")).close()
            .close();
        expected.open().open().contains("user", "Spammer").close().close();
        expected.open().open().eq("type", "create").close().close();
        expected.addSort("user", Order.ASC);
        expected.setOffset(30).setLimit(15);
        assertEquals(expected, captureQuery());
    }

    @Test
    void getTheChangesOfAUserBetweenTwoDates() throws Exception
    {
        LiveDataQuery query = new LiveDataQuery();
        // The changes of a user.
        query.setSource(new LiveDataQuery.Source(EventsLiveDataSource.ID));
        query.getSource().setParameter("user", "xwiki:XWiki.Spammer");
        query.setFilters(List.of(new LiveDataQuery.Filter("date", "between",
            "2026-12-01T00:00:00+01:00/2026-12-14T23:59:59+01:00")));

        this.store.get(query);

        SimpleEventQuery expected = new SimpleEventQuery();
        expected.eq("application", "xwiki");
        expected.not().eq("document", "xwiki:AntiSpam.Code.ReviewState");
        expected.eq("user", "xwiki:XWiki.Spammer");
        expected.open().open().greaterOrEq("date", EventsLiveDataEntryStore.parseDate("2026-12-01T00:00:00+01:00"))
            .lessOrEq("date", EventsLiveDataEntryStore.parseDate("2026-12-14T23:59:59+01:00")).close().close();
        // The most recent changes first.
        expected.addSort("date", Order.DESC);
        expected.setOffset(0).setLimit(15);
        assertEquals(expected, captureQuery());
        verifyNoInteractions(this.cleaner);
    }

    @Test
    void getTheChangesMatchingAnyOfSeveralDateRanges() throws Exception
    {
        LiveDataQuery query = new LiveDataQuery();
        query.setSource(new LiveDataQuery.Source(EventsLiveDataSource.ID));
        query.getSource().setParameter("user", "xwiki:XWiki.Spammer");
        query.setFilters(List.of(
            new LiveDataQuery.Filter("date", "between", false, "2026-12-01T00:00:00Z/2026-12-02T00:00:00Z",
                "not a date", "2026-12-10T00:00:00Z/2026-12-11T00:00:00Z"),
            new LiveDataQuery.Filter("author", "contains", "Spammer")));

        this.store.get(query);

        // Each range is a group, and the invalid date is ignored instead of turning the next filter into an
        // alternative.
        SimpleEventQuery expected = new SimpleEventQuery();
        expected.eq("application", "xwiki");
        expected.not().eq("document", "xwiki:AntiSpam.Code.ReviewState");
        expected.eq("user", "xwiki:XWiki.Spammer");
        expected.open()
            .open().greaterOrEq("date", EventsLiveDataEntryStore.parseDate("2026-12-01T00:00:00Z"))
            .lessOrEq("date", EventsLiveDataEntryStore.parseDate("2026-12-02T00:00:00Z")).close()
            .or()
            .open().greaterOrEq("date", EventsLiveDataEntryStore.parseDate("2026-12-10T00:00:00Z"))
            .lessOrEq("date", EventsLiveDataEntryStore.parseDate("2026-12-11T00:00:00Z")).close()
            .close();
        expected.open().open().contains("user", "Spammer").close().close();
        expected.addSort("date", Order.DESC);
        expected.setOffset(0).setLimit(15);
        assertEquals(expected, captureQuery());
    }

    @Test
    void displayAChangeWithHostileNames() throws Exception
    {
        String hostile = "<img src=x onerror=alert(1)>\"{{/html}}";
        Event event = mock(Event.class);
        when(event.getId()).thenReturn("1");
        when(event.getDate()).thenReturn(new Date(1700000000000L));
        when(event.getType()).thenReturn(hostile);
        when(event.getDocument()).thenReturn(PAGE_REFERENCE);
        when(event.getDocumentVersion()).thenReturn(hostile);
        when(event.getUser()).thenReturn(USER_REFERENCE);
        when(event.getWiki()).thenReturn(new WikiReference("xwiki"));
        when(this.result.stream()).thenReturn(Stream.of(event));
        when(this.serializer.serialize(PAGE_REFERENCE)).thenReturn(hostile);
        when(this.serializer.serialize(USER_REFERENCE)).thenReturn(hostile);
        when(this.xwiki.formatDate(any(), isNull(), eq(this.xcontext))).thenReturn(hostile);
        when(this.xwiki.exists(PAGE_REFERENCE, this.xcontext)).thenReturn(true);
        when(this.xwiki.getURL(eq(PAGE_REFERENCE), eq("viewrev"), any(), isNull(), eq(this.xcontext)))
            .thenReturn("/view/Page?\"" + hostile);

        Map<String, Object> entry = this.store.get(new LiveDataQuery()).getEntries().get(0);

        // The cells are displayed as HTML, so none of the names can add markup.
        for (String property : List.of("date", "page", "author", "type")) {
            String cell = String.valueOf(entry.get(property));
            assertFalse(cell.contains("<img"), cell);
            assertFalse(cell.contains("{{/html}}"), cell);
        }
        assertFalse(String.valueOf(entry.get("page")).contains("href=\"/view/Page?\""),
            String.valueOf(entry.get("page")));
    }

    @Test
    void displayAChange() throws Exception
    {
        Event event = mock(Event.class);
        when(event.getId()).thenReturn("event\"1");
        when(event.getDate()).thenReturn(new Date(1700000000000L));
        when(event.getType()).thenReturn("update");
        when(event.getDocument()).thenReturn(PAGE_REFERENCE);
        when(event.getDocumentVersion()).thenReturn("2.1");
        when(event.getUser()).thenReturn(USER_REFERENCE);
        when(event.getWiki()).thenReturn(new WikiReference("xwiki"));
        when(this.result.stream()).thenReturn(Stream.of(event));
        when(this.xwiki.formatDate(any(), isNull(), eq(this.xcontext))).thenReturn("2023/11/14 22:13");
        when(this.xwiki.exists(PAGE_REFERENCE, this.xcontext)).thenReturn(true);
        when(this.xwiki.getURL(PAGE_REFERENCE, "viewrev", "rev=2.1", null, this.xcontext))
            .thenReturn("/view/Page?rev=2.1");
        when(this.xwiki.getURL(PAGE_REFERENCE, "viewrev", "viewer=changes&rev2=2.1", null, this.xcontext))
            .thenReturn("/view/Page?viewer=changes&rev2=2.1");
        // The author is an untrusted user.
        XWikiDocument userDocument = mock(XWikiDocument.class);
        when(this.xwiki.getDocument(USER_REFERENCE, this.xcontext)).thenReturn(userDocument);
        BaseObject userObject = new BaseObject();
        userObject.setIntValue("active", 1);
        when(userDocument.getXObject(any(EntityReference.class))).thenReturn(userObject);
        LiveDataQuery query = new LiveDataQuery();
        query.setSource(new LiveDataQuery.Source(EventsLiveDataSource.ID));
        query.getSource().setParameter("reviewURL", "/view/AntiSpam/?form_token=token");

        Map<String, Object> entry = this.store.get(query).getEntries().get(0);

        assertEquals("event\"1", entry.get("id"));
        assertEquals("2023/11/14 22:13", entry.get("date"));
        assertEquals("<a href=\"/view/Page?rev=2.1\">xwiki:Space.Page (v2.1)</a>", entry.get("page"));
        assertEquals("xwiki:XWiki.Spammer <span class=\"antispam-badge antispam-badge-warning\">Untrusted</span>",
            entry.get("author"));
        assertEquals("update · <a href=\"/view/Page?viewer=changes&#38;rev2=2.1\">diff</a>", entry.get("type"));
        assertEquals("xwiki", entry.get("wiki"));
        assertEquals("<input type=\"checkbox\" name=\"event\" value=\"event&#34;1\""
            + " aria-label=\"Select this change\"/>", entry.get("select"));
        // The URL of the action marking the change and the older ones as reviewed.
        assertEquals("/view/AntiSpam/?form_token=token&reviewedUpTo=1700000000000", entry.get("reviewURL"));
    }

    @Test
    void getTheRecentChangesWithoutAdminRights()
    {
        when(this.authorization.hasAccess(Right.ADMIN, new WikiReference("xwiki"))).thenReturn(false);

        LiveDataException exception = assertThrows(LiveDataException.class, () -> this.store.get(new LiveDataQuery()));

        assertEquals("The recent changes are only displayed to the administrators.", exception.getMessage());
        verifyNoInteractions(this.eventStore);
    }

    private SimpleEventQuery captureQuery() throws Exception
    {
        ArgumentCaptor<SimpleEventQuery> captor = ArgumentCaptor.forClass(SimpleEventQuery.class);
        org.mockito.Mockito.verify(this.eventStore).search(captor.capture());
        return captor.getValue();
    }
}
