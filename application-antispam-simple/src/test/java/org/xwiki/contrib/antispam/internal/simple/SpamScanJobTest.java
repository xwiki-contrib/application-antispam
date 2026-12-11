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

import javax.inject.Provider;

import org.apache.solr.client.solrj.response.QueryResponse;
import org.apache.solr.common.SolrDocument;
import org.apache.solr.common.SolrDocumentList;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.mockito.ArgumentCaptor;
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
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.WARN);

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
        assertEquals("Found spam in [xwiki:Space.Page]: user [xwiki:XWiki.Author] has been disabled.",
            this.logCapture.getMessage(0));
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
        assertEquals("Found spam in [xwiki:Space.Page], which needs a review since user [xwiki:XWiki.Author] cannot "
            + "be disabled.", this.logCapture.getMessage(0));
    }

    @Test
    void scanLogsTheSpamOfDeletedUsersToReview() throws Exception
    {
        mockSearchResults(PAGE_REFERENCE);
        SpamLogEntry entry = mockSpam(this.page);
        when(this.xwiki.getDocument(AUTHOR_REFERENCE, this.xcontext)).thenReturn(mock(XWikiDocument.class));

        runScan(null, false);

        verify(this.model, never()).disableUser(any());
        assertTrue(entry.isToReview());
        assertEquals("Found spam in [xwiki:Space.Page], which needs a review since user [xwiki:XWiki.Author] cannot "
            + "be disabled.", this.logCapture.getMessage(0));
    }

    @Test
    void scanSkipsThePagesOfDisabledUsers() throws Exception
    {
        mockSearchResults(PAGE_REFERENCE);
        this.authorObject.setIntValue("active", 0);

        runScan(null, false);

        verify(this.detector, never()).detect(any(), any(), any(), any());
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
    }

    @Test
    void scanSkipsThePagesThatAreNotChecked() throws Exception
    {
        mockSearchResults(PAGE_REFERENCE);
        when(this.detector.isChecked(PAGE_REFERENCE)).thenReturn(false);

        runScan(null, false);

        verify(this.xwiki, never()).getDocument(PAGE_REFERENCE, this.xcontext);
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
        assertEquals("Found spam in [xwiki:Space.Page]: user [xwiki:XWiki.Author] has been disabled.",
            this.logCapture.getMessage(0));
        verify(this.xcontext).remove(SimpleSpamCheckerListener.XCONTEXT_MARKER_KEY);
        verify(this.xcontext).setUserReference(new DocumentReference("xwiki", "XWiki", "superadmin"));
    }

    @Test
    void scanWhenSpamCheckingIsNotActive() throws Exception
    {
        when(this.model.iSpamCheckingActive()).thenReturn(false);

        runScan(null, false);

        verifyNoInteractions(this.queryManager);
    }

    private void runScan(Date since, boolean profilesOnly)
    {
        SpamScanRequest request = new SpamScanRequest();
        request.setSince(since);
        request.setProfilesOnly(profilesOnly);
        this.job.initialize(request);
        this.job.run();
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
