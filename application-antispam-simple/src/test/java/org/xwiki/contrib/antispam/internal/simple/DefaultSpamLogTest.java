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

import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import javax.inject.Provider;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.contrib.antispam.SpamLogEntry;
import org.xwiki.model.internal.document.DefaultDocumentAuthors;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.DocumentReferenceResolver;
import org.xwiki.model.reference.EntityReference;
import org.xwiki.model.reference.EntityReferenceSerializer;
import org.xwiki.query.Query;
import org.xwiki.query.QueryManager;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import com.xpn.xwiki.XWiki;
import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link DefaultSpamLog}.
 *
 * @version $Id$
 */
@ComponentTest
class DefaultSpamLogTest
{
    private static final DocumentReference AUTHOR_REFERENCE = new DocumentReference("xwiki", "XWiki", "Spammer");

    private static final DocumentReference DOCUMENT_REFERENCE = new DocumentReference("xwiki", "Space", "Page");

    private static final DocumentReference LOG_ENTRY_CLASS_REFERENCE =
        new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "LogEntryClass");

    private static final List<String> SPAM_LOG_SPACES = Arrays.asList("AntiSpam", "Code", "SpamLog");

    @InjectMockComponents
    private DefaultSpamLog spamLog;

    @MockComponent
    private Provider<XWikiContext> contextProvider;

    @MockComponent
    private EntityReferenceSerializer<String> serializer;

    @MockComponent
    private DocumentReferenceResolver<String> resolver;

    @MockComponent
    private QueryManager queryManager;

    private XWikiContext xcontext;

    private XWiki xwiki;

    @BeforeEach
    void setUp()
    {
        this.xcontext = mock(XWikiContext.class);
        this.xwiki = mock(XWiki.class);
        when(this.contextProvider.get()).thenReturn(this.xcontext);
        when(this.xcontext.getWiki()).thenReturn(this.xwiki);
        when(this.serializer.serialize(AUTHOR_REFERENCE)).thenReturn("xwiki:XWiki.Spammer");
        when(this.serializer.serialize(DOCUMENT_REFERENCE)).thenReturn("xwiki:Space.Page");
        when(this.resolver.resolve("xwiki:XWiki.Spammer")).thenReturn(AUTHOR_REFERENCE);
        when(this.resolver.resolve("xwiki:Space.Page")).thenReturn(DOCUMENT_REFERENCE);
    }

    @Test
    void logStoresTheEntryInANewHiddenPage() throws Exception
    {
        Map<String, String> matches = new LinkedHashMap<>();
        matches.put("casino", "best\ncasino");
        matches.put("bet", "bet now");
        SpamLogEntry entry = new SpamLogEntry(AUTHOR_REFERENCE, DOCUMENT_REFERENCE, SpamLogEntry.Reason.KEYWORDS,
            SpamLogEntry.Source.SAVE).setMatchedContent(matches).setIP("203.0.113.3").setUserDisabled(true);
        String baseName = "Entry-" + new SimpleDateFormat("yyyyMMdd-HHmmss-SSS", Locale.ROOT).format(entry.getDate());

        // An entry has already been logged in the same millisecond.
        XWikiDocument existingDocument = mock(XWikiDocument.class);
        when(this.xwiki.getDocument((EntityReference) new DocumentReference("xwiki", SPAM_LOG_SPACES, baseName),
            this.xcontext)).thenReturn(existingDocument);
        XWikiDocument logDocument = mock(XWikiDocument.class);
        when(logDocument.isNew()).thenReturn(true);
        when(logDocument.getAuthors()).thenReturn(new DefaultDocumentAuthors(logDocument));
        BaseObject logObject = new BaseObject();
        when(logDocument.newXObject(LOG_ENTRY_CLASS_REFERENCE, this.xcontext)).thenReturn(logObject);
        DocumentReference logReference = new DocumentReference("xwiki", SPAM_LOG_SPACES, baseName + "-1");
        when(this.xwiki.getDocument((EntityReference) logReference, this.xcontext)).thenReturn(logDocument);

        this.spamLog.log(entry);

        verify(logDocument).setHidden(true);
        verify(this.xwiki).saveDocument(logDocument, "New spam log entry", true, this.xcontext);
        assertEquals(entry.getDate(), logObject.getDateValue("date"));
        assertEquals("xwiki:XWiki.Spammer", logObject.getStringValue("author"));
        assertEquals("xwiki:Space.Page", logObject.getStringValue("document"));
        assertEquals("203.0.113.3", logObject.getStringValue("ip"));
        assertEquals("keywords", logObject.getStringValue("reason"));
        assertEquals("save", logObject.getStringValue("source"));
        assertEquals(1, logObject.getIntValue("userDisabled"));
        assertEquals(0, logObject.getIntValue("addedEarlier"));
        assertEquals("handled", logObject.getStringValue("status"));
        assertEquals("casino = [...best<NL>casino...]\nbet = [...bet now...]",
            logObject.getLargeStringValue("matches"));
        // Nobody has reviewed it.
        assertEquals("", logObject.getStringValue("reviewer"));
        assertNull(logObject.getDateValue("reviewDate"));
    }

    @Test
    void logTheDeletionOfAnAuthorByAnAdministrator() throws Exception
    {
        DocumentReference adminReference = new DocumentReference("xwiki", "XWiki", "Admin");
        when(this.serializer.serialize(adminReference)).thenReturn("xwiki:XWiki.Admin");
        SpamLogEntry entry = new SpamLogEntry(AUTHOR_REFERENCE, AUTHOR_REFERENCE, SpamLogEntry.Reason.ADMINISTRATOR,
            SpamLogEntry.Source.MANUAL).setStatus(SpamLogEntry.Status.SPAM).setReviewerReference(adminReference);
        XWikiDocument logDocument = mock(XWikiDocument.class);
        when(logDocument.isNew()).thenReturn(true);
        when(logDocument.getAuthors()).thenReturn(new DefaultDocumentAuthors(logDocument));
        BaseObject logObject = new BaseObject();
        when(logDocument.newXObject(LOG_ENTRY_CLASS_REFERENCE, this.xcontext)).thenReturn(logObject);
        when(this.xwiki.getDocument(any(EntityReference.class), eq(this.xcontext))).thenReturn(logDocument);

        this.spamLog.log(entry);

        assertEquals("administrator", logObject.getStringValue("reason"));
        assertEquals("manual", logObject.getStringValue("source"));
        assertEquals("spam", logObject.getStringValue("status"));
        assertEquals("xwiki:XWiki.Admin", logObject.getStringValue("reviewer"));
        assertEquals(entry.getDate(), logObject.getDateValue("reviewDate"));
    }

    @Test
    void getEntriesToReview() throws Exception
    {
        Query query = mock(Query.class);
        when(this.queryManager.createQuery(any(), eq(Query.XWQL))).thenReturn(query);
        when(query.execute()).thenReturn(Arrays.asList("Entry-2", "Entry-1"));

        Date date = new Date();
        BaseObject scanObject = new BaseObject();
        scanObject.setDateValue("date", date);
        scanObject.setStringValue("author", "xwiki:XWiki.Spammer");
        scanObject.setStringValue("document", "xwiki:Space.Page");
        scanObject.setStringValue("ip", "");
        scanObject.setStringValue("reason", "profile_links");
        scanObject.setStringValue("source", "scan");
        scanObject.setIntValue("userDisabled", 0);
        // The spam was already in the page before the change of its author.
        scanObject.setIntValue("addedEarlier", 1);
        scanObject.setLargeStringValue("matches", "https://spam.example = [...link...]\ncasino = [...a<NL>b...]");
        mockLogDocument("Entry-2", scanObject);
        BaseObject guestObject = new BaseObject();
        guestObject.setDateValue("date", date);
        guestObject.setStringValue("author", "");
        guestObject.setStringValue("document", "xwiki:Space.Page");
        guestObject.setStringValue("ip", "203.0.113.3");
        guestObject.setStringValue("reason", "ip_address");
        guestObject.setStringValue("source", "save");
        // A status set by a reviewer wins over the one computed from the source.
        guestObject.setStringValue("status", "not_spam");
        mockLogDocument("Entry-1", guestObject);

        List<SpamLogEntry> entries = this.spamLog.getEntries(10, 5, true);

        verify(this.queryManager).createQuery("select doc.name from Document doc, doc.object(AntiSpam.Code.LogEntryClass) "
            + "as entry where doc.space = 'AntiSpam.Code.SpamLog' and entry.status = 'to_review' "
            + "order by entry.date desc, doc.name desc", Query.XWQL);
        verify(query).setOffset(10);
        verify(query).setLimit(5);
        assertEquals(2, entries.size());
        SpamLogEntry scanEntry = entries.get(0);
        assertEquals(date, scanEntry.getDate());
        assertEquals(AUTHOR_REFERENCE, scanEntry.getAuthorReference());
        assertEquals(DOCUMENT_REFERENCE, scanEntry.getDocumentReference());
        assertNull(scanEntry.getIP());
        assertEquals(SpamLogEntry.Reason.PROFILE_LINKS, scanEntry.getReason());
        assertEquals(SpamLogEntry.Status.TO_REVIEW, scanEntry.getStatus());
        assertTrue(scanEntry.isAddedEarlier());
        Map<String, String> expectedMatches = new LinkedHashMap<>();
        expectedMatches.put("https://spam.example", "link");
        expectedMatches.put("casino", "a<NL>b");
        assertEquals(expectedMatches, scanEntry.getMatchedContent());
        SpamLogEntry guestEntry = entries.get(1);
        assertNull(guestEntry.getAuthorReference());
        assertEquals("203.0.113.3", guestEntry.getIP());
        assertEquals(SpamLogEntry.Status.NOT_SPAM, guestEntry.getStatus());
        // Logged before the property existed.
        assertFalse(guestEntry.isAddedEarlier());
        assertEquals(Collections.emptyMap(), guestEntry.getMatchedContent());
    }

    @Test
    void countEntries() throws Exception
    {
        Query query = mock(Query.class);
        when(this.queryManager.createQuery(any(), eq(Query.XWQL))).thenReturn(query);
        when(query.execute()).thenReturn(Collections.singletonList(3L), Collections.emptyList());
        Date since = new Date();

        assertEquals(3, this.spamLog.countEntries(since, SpamLogEntry.Source.SAVE, SpamLogEntry.Status.TO_REVIEW));
        assertEquals(0, this.spamLog.countEntries(null, null, null));

        verify(this.queryManager).createQuery("select count(doc.name) from Document doc, "
            + "doc.object(AntiSpam.Code.LogEntryClass) as entry where doc.space = 'AntiSpam.Code.SpamLog' "
            + "and entry.date >= :since and entry.source = :source and entry.status = :status", Query.XWQL);
        verify(this.queryManager).createQuery("select count(doc.name) from Document doc, "
            + "doc.object(AntiSpam.Code.LogEntryClass) as entry where doc.space = 'AntiSpam.Code.SpamLog'", Query.XWQL);
        verify(query).bindValue("since", since);
        verify(query).bindValue("source", "save");
        verify(query).bindValue("status", "to_review");
    }

    @Test
    void hasEntry() throws Exception
    {
        Query query = mock(Query.class);
        when(this.queryManager.createQuery(any(), eq(Query.XWQL))).thenReturn(query);
        Date since = new Date();
        when(query.execute()).thenReturn(Collections.singletonList("Entry-1"), Collections.emptyList());

        assertTrue(this.spamLog.hasEntry(DOCUMENT_REFERENCE, since));
        assertFalse(this.spamLog.hasEntry(DOCUMENT_REFERENCE, since));

        verify(query, times(2)).bindValue("document", "xwiki:Space.Page");
        verify(query, times(2)).bindValue("since", since);
    }

    private void mockLogDocument(String name, BaseObject logObject) throws Exception
    {
        XWikiDocument logDocument = mock(XWikiDocument.class);
        when(logDocument.getXObject(LOG_ENTRY_CLASS_REFERENCE)).thenReturn(logObject);
        when(this.xwiki.getDocument(new DocumentReference("xwiki", SPAM_LOG_SPACES, name), this.xcontext))
            .thenReturn(logDocument);
    }
}
