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
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Map;

import javax.inject.Provider;

import org.apache.solr.client.solrj.response.QueryResponse;
import org.apache.solr.common.SolrDocument;
import org.apache.solr.common.SolrDocumentList;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.xwiki.contrib.antispam.KeywordMatch;
import org.xwiki.contrib.antispam.SpamCheckerProtectionManager;
import org.xwiki.contrib.antispam.SpamLog;
import org.xwiki.contrib.antispam.SpamLogEntry;
import org.xwiki.contrib.antispam.internal.SpamScanRequest;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.DocumentReferenceResolver;
import org.xwiki.model.reference.EntityReference;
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
import com.xpn.xwiki.objects.BaseObject;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link SpamScanJob}.
 *
 * @version $Id$
 */
@ComponentTest
class SpamScanJobTest
{
    private static final DocumentReference AUTHOR_REFERENCE = new DocumentReference("xwiki", "XWiki", "Author");

    private static final DocumentReference PAGE_REFERENCE = new DocumentReference("xwiki", "Space", "Page");

    @RegisterExtension
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.INFO);

    @InjectMockComponents
    private SpamScanJob job;

    @MockComponent
    private QueryManager queryManager;

    @MockComponent
    private DocumentReferenceResolver<SolrDocument> solrDocumentReferenceResolver;

    @MockComponent
    private DocumentSpamDetector detector;

    @MockComponent
    private SpamCheckerProtectionManager protectionManager;

    @MockComponent
    private SpamCheckerModel model;

    @MockComponent
    private SpamLog spamLog;

    @MockComponent
    private Provider<XWikiContext> contextProvider;

    @MockComponent
    private SpamScanNotifier notifier;

    private XWikiContext xcontext;

    private XWiki xwiki;

    private Query query;

    private BaseObject authorObject;

    private XWikiDocument page;

    @BeforeEach
    void setUp() throws Exception
    {
        this.xcontext = mock(XWikiContext.class);
        this.xwiki = mock(XWiki.class);
        when(this.contextProvider.get()).thenReturn(this.xcontext);
        when(this.xcontext.getWiki()).thenReturn(this.xwiki);
        when(this.xcontext.getMainXWiki()).thenReturn("xwiki");
        when(this.model.iSpamCheckingActive()).thenReturn(true);
        when(this.detector.isChecked(any())).thenReturn(true);

        this.query = mock(Query.class);
        when(this.queryManager.createQuery("*:*", "solr")).thenReturn(this.query);

        XWikiDocument authorDocument = mock(XWikiDocument.class);
        this.authorObject = new BaseObject();
        this.authorObject.setIntValue("active", 1);
        when(authorDocument.getXObject(any(EntityReference.class))).thenReturn(this.authorObject);
        when(this.xwiki.getDocument(AUTHOR_REFERENCE, this.xcontext)).thenReturn(authorDocument);

        this.page = mockPage(PAGE_REFERENCE);
    }

    @Test
    void scanDisablesTheAuthorOfSpam() throws Exception
    {
        mockSearchResults(PAGE_REFERENCE);
        SpamLogEntry entry = mockSpam(this.page);

        runScan(null, false);

        verify(this.model).disableUser(AUTHOR_REFERENCE);
        verify(this.model).logDisabledUser(AUTHOR_REFERENCE);
        verify(this.spamLog).log(entry);
        assertTrue(entry.isUserDisabled());
        assertLogs("Found spam in [xwiki:Space.Page]: user [xwiki:XWiki.Author] has been disabled.",
            "Scanned [1] pages, found spam in [1] of them.");
        verify(this.notifier).notify(List.of(entry));
    }

    @Test
    void scanChecksThePagesInTheirWiki() throws Exception
    {
        DocumentReference subwikiPageReference = new DocumentReference("subwiki", "Space", "Page");
        XWikiDocument subwikiPage = mockPage(subwikiPageReference);
        mockSearchResults(subwikiPageReference);
        when(this.xcontext.getWikiId()).thenReturn("xwiki");
        List<String> wikiIds = new ArrayList<>();
        when(this.detector.detect(subwikiPage, AUTHOR_REFERENCE, null, SpamLogEntry.Source.SCAN)).then(invocation -> {
            wikiIds.add(this.xcontext.getWikiId());
            return null;
        });
        doAnswer(invocation -> when(this.xcontext.getWikiId()).thenReturn(invocation.getArgument(0))).when(
            this.xcontext).setWikiId(any());

        runScan(null, false);

        assertEquals(List.of("subwiki"), wikiIds);
        assertEquals("xwiki", this.xcontext.getWikiId());
        assertLogs("Scanned [1] pages, found spam in [0] of them.");
    }

    @Test
    void scanLogsTheSpamOfProtectedUsersToReview() throws Exception
    {
        mockSearchResults(PAGE_REFERENCE);
        SpamLogEntry entry = mockSpam(this.page);
        when(this.protectionManager.isProtectedUser(AUTHOR_REFERENCE, PAGE_REFERENCE)).thenReturn(true);

        runScan(null, false);

        verify(this.model, never()).disableUser(any());
        verify(this.spamLog).log(entry);
        assertTrue(entry.isToReview());
        assertLogs("Found spam in [xwiki:Space.Page], which needs a review since user [xwiki:XWiki.Author] cannot "
            + "be disabled.", "Scanned [1] pages, found spam in [1] of them.");
    }

    @Test
    void scanLogsTheSpamAddedBeforeTheLastChangeToReview() throws Exception
    {
        mockSearchResults(PAGE_REFERENCE);
        // A legitimate user changed a page whose spam an earlier change added.
        SpamLogEntry entry = mockSpam(this.page).setAddedEarlier(true);

        runScan(null, false);

        verify(this.model, never()).disableUser(any());
        verify(this.spamLog).log(entry);
        assertTrue(entry.isToReview());
        assertLogs("Found spam in [xwiki:Space.Page], which needs a review since it was already there before the last "
            + "change, made by [xwiki:XWiki.Author].", "Scanned [1] pages, found spam in [1] of them.");
    }

    @Test
    void scanLogsTheSpamOfDeletedUsersToReview() throws Exception
    {
        mockSearchResults(PAGE_REFERENCE);
        SpamLogEntry entry = mockSpam(this.page);
        XWikiDocument authorDocument = mock(XWikiDocument.class);
        when(this.xwiki.getDocument(AUTHOR_REFERENCE, this.xcontext)).thenReturn(authorDocument);

        runScan(null, false);

        verify(this.model, never()).disableUser(any());
        assertTrue(entry.isToReview());
        assertLogs("Found spam in [xwiki:Space.Page], which needs a review since user [xwiki:XWiki.Author] cannot "
            + "be disabled.", "Scanned [1] pages, found spam in [1] of them.");
    }

    @Test
    void scanSkipsThePagesOfDisabledUsers() throws Exception
    {
        mockSearchResults(PAGE_REFERENCE);
        this.authorObject.setIntValue("active", 0);

        runScan(null, false);

        verify(this.detector, never()).detect(any(), any(), any(), any());
        assertLogs("Scanned [1] pages, found spam in [0] of them.");
    }

    @Test
    void scanSkipsThePagesWhoseSpamIsAlreadyLogged() throws Exception
    {
        mockSearchResults(PAGE_REFERENCE);
        Date date = new Date();
        when(this.page.getDate()).thenReturn(date);
        when(this.spamLog.hasEntry(PAGE_REFERENCE, date)).thenReturn(true);

        runScan(null, false);

        verify(this.detector, never()).detect(any(), any(), any(), any());
        assertLogs("Scanned [1] pages, found spam in [0] of them.");
    }

    @Test
    void scanSkipsThePagesThatAreNotChecked() throws Exception
    {
        mockSearchResults(PAGE_REFERENCE);
        when(this.detector.isChecked(PAGE_REFERENCE)).thenReturn(false);

        runScan(null, false);

        verify(this.xwiki, never()).getDocument(PAGE_REFERENCE, this.xcontext);
        assertLogs("Scanned [1] pages, found spam in [0] of them.");
    }

    @Test
    void scanGoesThroughAllTheResults() throws Exception
    {
        DocumentReference otherPageReference = new DocumentReference("xwiki", "Space", "Other");
        XWikiDocument otherPage = mockPage(otherPageReference);
        mockSearchResults(PAGE_REFERENCE, otherPageReference);
        mockSpam(otherPage);

        runScan(new Date(0), true);

        // One search per batch, and a last one returning no result.
        verify(this.query, times(3)).bindValue("fq",
            "type:DOCUMENT AND class:XWiki.XWikiUsers AND date:[1970-01-01T00:00:00Z TO *]");
        verify(this.query).setOffset(2);
        verify(this.detector).detect(this.page, AUTHOR_REFERENCE, null, SpamLogEntry.Source.SCAN);
        verify(this.model).disableUser(AUTHOR_REFERENCE);
        assertLogs("Found spam in [xwiki:Space.Page]: user [xwiki:XWiki.Author] has been disabled.",
            "Scanned [2] pages, found spam in [1] of them.");
        verify(this.xcontext).remove(SimpleSpamCheckerListener.XCONTEXT_MARKER_KEY);
        verify(this.xcontext).setUserReference(new DocumentReference("xwiki", "XWiki", "superadmin"));
    }

    @Test
    void scanWhenSpamCheckingIsNotActive()
    {
        when(this.model.iSpamCheckingActive()).thenReturn(false);

        runScan(null, false);

        verifyNoInteractions(this.queryManager);
        assertLogs("Spam checking is not active, the pages are not scanned.");
    }

    @Test
    void searchTheKeywordsTyped() throws Exception
    {
        DocumentReference otherPageReference = new DocumentReference("xwiki", "Space", "Other");
        mockPage(otherPageReference);
        mockSearchResults(PAGE_REFERENCE, otherPageReference);
        // Keywords can be tested before activating spam checking.
        when(this.model.iSpamCheckingActive()).thenReturn(false);
        List<String> keywords = List.of("casino");
        when(this.model.parseKeywords("# Test\ncasino")).thenReturn(keywords);
        when(this.detector.matchKeywords(this.page, keywords)).thenReturn(Map.of("casino", "best\ncasino"));

        runScan(null, false, "# Test\ncasino");

        // Nothing is disabled nor logged.
        verify(this.detector, never()).detect(any(), any(), any(), any());
        verifyNoInteractions(this.spamLog, this.notifier);
        verify(this.model, never()).disableUser(any());
        assertLogs("The keywords match [xwiki:Space.Page], last modified by [xwiki:XWiki.Author]: "
            + "[casino = [...best<NL>casino...]]", "Scanned [2] pages, the keywords match [1] of them.");
        // The pages found are listed with their author, for an administrator to choose the authors to delete.
        List<KeywordMatch> matches = this.job.getStatus().getKeywordMatches();
        assertEquals(1, matches.size());
        assertEquals(PAGE_REFERENCE, matches.get(0).getDocumentReference());
        assertEquals(AUTHOR_REFERENCE, matches.get(0).getAuthorReference());
        assertEquals(Map.of("casino", "best\ncasino"), matches.get(0).getMatchedContent());
    }

    @Test
    void searchTheSpamKeywordsIncludingThePagesOfDisabledUsers() throws Exception
    {
        mockSearchResults(PAGE_REFERENCE);
        // The spam of the disabled users is still in their pages.
        this.authorObject.setIntValue("active", 0);
        List<String> keywords = List.of("casino");
        // The spam keywords of the wiki of the page.
        when(this.model.getSpamKeywords()).thenReturn(keywords);
        when(this.detector.matchKeywords(this.page, keywords)).thenReturn(Map.of("casino", "casino"));
        SpamScanRequest request = new SpamScanRequest();
        request.setAllKeywords(true);

        this.job.initialize(request);
        this.job.run();

        verify(this.xcontext).setWikiId("xwiki");
        verifyNoInteractions(this.spamLog, this.notifier);
        verify(this.model, never()).parseKeywords(any());
        assertEquals(List.of(PAGE_REFERENCE), this.job.getStatus().getKeywordMatches().stream()
            .map(KeywordMatch::getDocumentReference).toList());
        assertLogs("The keywords match [xwiki:Space.Page], last modified by [xwiki:XWiki.Author]: "
            + "[casino = [...casino...]]", "Scanned [1] pages, the keywords match [1] of them.");
    }

    @Test
    void searchInvalidKeywords()
    {
        when(this.model.parseKeywords("casino\n(\nbet[")).thenReturn(List.of("casino", "(", "bet["));

        runScan(null, false, "casino\n(\nbet[");

        verifyNoInteractions(this.queryManager, this.detector);
        assertLogs("The keyword [(] is not a valid regular expression: Unclosed group",
            "The keyword [bet[] is not a valid regular expression: Unclosed character class",
            "No page has been checked. Please fix the keywords and test them again.");
    }

    private void runScan(Date since, boolean profilesOnly)
    {
        runScan(since, profilesOnly, null);
    }

    private void runScan(Date since, boolean profilesOnly, String testedKeywords)
    {
        SpamScanRequest request = new SpamScanRequest();
        request.setTestedKeywords(testedKeywords);
        request.setSince(since);
        request.setProfilesOnly(profilesOnly);
        this.job.initialize(request);
        this.job.run();
    }

    /**
     * Assert the messages logged by the scan, between the ones of the job framework.
     */
    private void assertLogs(String... messages)
    {
        List<String> expected = new ArrayList<>();
        expected.add("Starting job of type [antispamScan] with identifier [[antispamScan]]");
        expected.addAll(Arrays.asList(messages));
        expected.add("Finished job of type [antispamScan] with identifier [[antispamScan]]");
        List<String> actual = new ArrayList<>();
        for (int i = 0; i < this.logCapture.size(); i++) {
            actual.add(this.logCapture.getMessage(i));
        }
        assertEquals(expected, actual);
    }

    private XWikiDocument mockPage(DocumentReference reference) throws Exception
    {
        XWikiDocument document = mock(XWikiDocument.class);
        when(document.getAuthorReference()).thenReturn(AUTHOR_REFERENCE);
        when(this.xwiki.getDocument(reference, this.xcontext)).thenReturn(document);
        return document;
    }

    private SpamLogEntry mockSpam(XWikiDocument document) throws Exception
    {
        SpamLogEntry entry = new SpamLogEntry(AUTHOR_REFERENCE, PAGE_REFERENCE, SpamLogEntry.Reason.KEYWORDS,
            SpamLogEntry.Source.SCAN);
        when(this.detector.detect(document, AUTHOR_REFERENCE, null, SpamLogEntry.Source.SCAN)).thenReturn(entry);
        return entry;
    }

    /**
     * Return the passed pages in batches of one page.
     */
    private void mockSearchResults(DocumentReference... references) throws Exception
    {
        List<Object> responses = new ArrayList<>();
        for (DocumentReference reference : references) {
            SolrDocument solrDocument = new SolrDocument();
            solrDocument.setField("id", reference.toString());
            when(this.solrDocumentReferenceResolver.resolve(solrDocument)).thenReturn(reference);
            responses.add(mockResponse(references.length, solrDocument));
        }
        responses.add(mockResponse(references.length));
        List<Object> first = Collections.singletonList(responses.get(0));
        @SuppressWarnings("unchecked")
        List<Object>[] others = responses.subList(1, responses.size()).stream().map(Collections::singletonList)
            .toArray(List[]::new);
        when(this.query.execute()).thenReturn(first, others);
    }

    private QueryResponse mockResponse(long numFound, SolrDocument... solrDocuments)
    {
        SolrDocumentList results = new SolrDocumentList();
        results.setNumFound(numFound);
        results.addAll(Arrays.asList(solrDocuments));
        QueryResponse response = mock(QueryResponse.class);
        when(response.getResults()).thenReturn(results);
        return response;
    }
}
