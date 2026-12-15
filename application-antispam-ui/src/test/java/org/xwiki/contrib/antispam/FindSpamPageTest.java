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
package org.xwiki.contrib.antispam;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Map;

import org.jsoup.nodes.Document;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.xwiki.container.servlet.HttpServletResponseStub;
import org.xwiki.contrib.antispam.internal.SpamScanRequest;
import org.xwiki.contrib.antispam.script.AntiSpamScriptService;
import org.xwiki.csrf.script.CSRFTokenScriptService;
import org.xwiki.eventstream.EventQuery;
import org.xwiki.eventstream.query.CompareQueryCondition;
import org.xwiki.eventstream.query.SimpleEventQuery;
import org.xwiki.job.Job;
import org.xwiki.job.event.status.JobStatus;
import org.xwiki.logging.LogQueue;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.LocalDocumentReference;
import org.xwiki.model.script.ModelScriptService;
import org.xwiki.script.service.ScriptService;
import org.xwiki.test.annotation.ComponentList;
import org.xwiki.test.page.HTML50ComponentList;
import org.xwiki.test.page.PageTest;
import org.xwiki.test.page.XWikiSyntax21ComponentList;
import org.xwiki.user.internal.document.CurrentUserReferenceResolver;

import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.web.XWikiServletResponseStub;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Page test for the document {@code AntiSpam.Code.FindSpam}.
 *
 * @version $Id$
 */
@ComponentList({
    CurrentUserReferenceResolver.class,
    ModelScriptService.class
})
@HTML50ComponentList
@XWikiSyntax21ComponentList
class FindSpamPageTest extends PageTest
{
    private static final DocumentReference FIND_SPAM_REFERENCE =
        new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "FindSpam");

    private static final long DAY = 24L * 60 * 60 * 1000;

    private static final String SPECIAL = "\"/><b>y</b>{{/html}}";

    private AntiSpamScriptService antiSpamScriptService;

    private CSRFTokenScriptService csrfScriptService;

    @BeforeEach
    void setUp() throws Exception
    {
        this.antiSpamScriptService = mock(AntiSpamScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "antispam", this.antiSpamScriptService);

        this.csrfScriptService = mock(CSRFTokenScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "csrf", this.csrfScriptService);
        when(this.csrfScriptService.getToken()).thenReturn("token");
        when(this.csrfScriptService.isTokenValid("token")).thenReturn(true);

        loadPage(FIND_SPAM_REFERENCE);
    }

    @Test
    void searchTheRecentChanges() throws Exception
    {
        submit("changes");
        this.stubRequest.put("days", "3");
        this.stubRequest.put("keywords", "casino");
        when(this.antiSpamScriptService.findSpam(any(), any(), anyBoolean())).thenReturn(mock(Job.class));
        List<String> redirects = recordRedirects();
        long before = System.currentTimeMillis();

        renderHTMLPage(FIND_SPAM_REFERENCE);

        ArgumentCaptor<Date> sinceCaptor = ArgumentCaptor.forClass(Date.class);
        verify(this.antiSpamScriptService).findSpam(eq("casino"), sinceCaptor.capture(), eq(false));
        long since = sinceCaptor.getValue().getTime();
        assertTrue(since >= before - 3 * DAY && since <= System.currentTimeMillis() - 3 * DAY);
        // The search is displayed in its tab, without the parameters of the form.
        assertEquals(List.of("/xwiki/bin/view/AntiSpam/Code/FindSpam?findTab=keywords"), redirects);
    }

    @Test
    void searchTheSpamKeywordsInAllProfiles() throws Exception
    {
        submit("profiles");
        recordRedirects();

        renderHTMLPage(FIND_SPAM_REFERENCE);

        verify(this.antiSpamScriptService).findSpam(null, null, true);
    }

    @Test
    void searchWhileAnotherSearchRuns() throws Exception
    {
        JobStatus jobStatus = mock(JobStatus.class);
        when(jobStatus.getState()).thenReturn(JobStatus.State.RUNNING);
        when(jobStatus.getRequest()).thenReturn(new SpamScanRequest());
        when(this.antiSpamScriptService.getCurrentSearchJobStatus()).thenReturn(jobStatus);
        submit("all");

        Document html = renderHTMLPage(FIND_SPAM_REFERENCE);

        verify(this.antiSpamScriptService, never()).findSpam(any(), any(), anyBoolean());
        assertTrue(html.select(".warningmessage").text().startsWith("Another search is already running"),
            html.html());
        assertEquals("/xwiki/bin/view/AntiSpam/Code/FindSpam?findTab=keywords",
            html.select("#antispamFindRunning").attr("data-done-url"));
    }

    @Test
    void searchStartedByAnotherAdministratorMeanwhile() throws Exception
    {
        submit("all");
        List<String> redirects = recordRedirects();
        // Another search has been started since the page was displayed: only one runs at a time.
        JobStatus jobStatus = mock(JobStatus.class);
        when(jobStatus.getState()).thenReturn(JobStatus.State.RUNNING);
        when(jobStatus.getRequest()).thenReturn(new SpamScanRequest());
        when(this.antiSpamScriptService.getCurrentSearchJobStatus()).thenReturn(null, jobStatus);
        when(this.antiSpamScriptService.findSpam(any(), any(), anyBoolean())).thenReturn(null);

        Document html = renderHTMLPage(FIND_SPAM_REFERENCE);

        assertTrue(redirects.isEmpty());
        assertTrue(html.select(".warningmessage").text().startsWith("Another search is already running"),
            html.html());
        assertEquals(1, html.select("#antispamFindRunning").size(), html.html());
    }

    @Test
    void searchWithInvalidToken() throws Exception
    {
        submit("all");
        when(this.csrfScriptService.isTokenValid("token")).thenReturn(false);

        Document html = renderHTMLPage(FIND_SPAM_REFERENCE);

        verify(this.antiSpamScriptService, never()).findSpam(any(), any(), anyBoolean());
        assertEquals(1, html.select("form#antispamFindSpam").size());
    }

    @Test
    void displayTheForm() throws Exception
    {
        Document html = renderHTMLPage(FIND_SPAM_REFERENCE);

        assertEquals("Pages", html.select("#antispamFindSpam fieldset.antispam-scope > legend").text());
        assertEquals(List.of("changes", "profiles", "all"),
            html.select("#antispamFindSpam fieldset.antispam-scope input[name=scope]").eachAttr("value"));
        // The definition list only holds the keywords, with their definition.
        assertEquals(1, html.select("#antispamFindSpam dl > dt").size());
        assertEquals(1, html.select("#antispamFindSpam dl > dd").size());
    }

    @Test
    void displayThePagesFoundByAuthor() throws Exception
    {
        this.xwiki.getUserClass(this.context);
        DocumentReference spammer = createUser("Spammer" + SPECIAL, 0);
        DocumentReference admin = createUser("Admin", 1);
        when(this.antiSpamScriptService.isTrustedUser(admin)).thenReturn(true);
        when(this.antiSpamScriptService.isProtectedUser(admin, FIND_SPAM_REFERENCE)).thenReturn(true);
        DocumentReference firstPage = new DocumentReference("xwiki", "Sandbox", "First" + SPECIAL);
        DocumentReference secondPage = new DocumentReference("xwiki", "Sandbox", "Second");
        when(this.antiSpamScriptService.getKeywordMatches()).thenReturn(List.of(
            new KeywordMatch(firstPage, spammer, Map.of("casino", "best casino" + SPECIAL)),
            new KeywordMatch(secondPage, admin, Map.of("casino", "casino night")),
            new KeywordMatch(secondPage, spammer, Map.of("bet", "bet now"))));
        when(this.antiSpamScriptService.createEventQuery()).thenAnswer(invocation -> new SimpleEventQuery());
        // The authors are displayed sorted: the admin first.
        when(this.antiSpamScriptService.countEvents(any())).thenReturn(3L, 1L);
        LogQueue log = new LogQueue();
        log.info("Scanned [{}] pages, the keywords match [{}] of them.", 2, 3);
        log.warn("Only the first [{}] pages matching the keywords are listed.", 1000);
        finishSearch(log);

        Document html = renderHTMLPage(FIND_SPAM_REFERENCE);

        assertTrue(html.select("b").isEmpty(), html.html());
        assertTrue(html.select("#antispamFindLastRun").text().startsWith("Search of the spam keywords in all the "
            + "pages, finished on "), html.html());
        assertEquals(List.of("Only the first [1000] pages matching the keywords are listed."),
            html.select("#antispamFindProblems li").eachText());
        // Grouped by author, sorted by author.
        assertEquals(List.of(admin.toString() + " Protected 3 events", spammer.toString() + " Disabled 1 event"),
            html.select(".antispam-author").eachText());
        assertEquals("/xwiki/bin/view/AntiSpam/Code/FindSpam?findTab=user&user="
            + URLEncoder.encode(spammer.toString(), StandardCharsets.UTF_8),
            html.select(".antispam-author-events").get(1).attr("href"));
        assertEquals(List.of(admin.toString(), spammer.toString()),
            html.select("#antispamKeywordMatches input[name=author]").eachAttr("value"));
        // The protected users cannot be deleted.
        assertEquals(List.of(admin.toString()),
            html.select("#antispamKeywordMatches input[name=author][disabled]").eachAttr("value"));
        // The other authors are selected by default.
        assertEquals(List.of(spammer.toString()),
            html.select("#antispamKeywordMatches input[name=author][checked]").eachAttr("value"));
        assertEquals(List.of("casino: casino night", "casino: best casino" + SPECIAL, "bet: bet now"),
            html.select(".antispam-matched-content li").eachText());
        assertEquals("/xwiki/bin/view/AntiSpam/Code/DeleteAuthors", html.select("#antispamKeywordMatches")
            .attr("action"));
        // The events counted are the ones the user's changes list: the changes of the pages.
        ArgumentCaptor<EventQuery> countedQuery = ArgumentCaptor.forClass(EventQuery.class);
        verify(this.antiSpamScriptService, times(2)).countEvents(countedQuery.capture());
        assertTrue(((SimpleEventQuery) countedQuery.getValue()).getConditions()
            .contains(new CompareQueryCondition("application", "xwiki", CompareQueryCondition.CompareType.EQUALS)));
    }

    @Test
    void displayASearchWithoutResult() throws Exception
    {
        finishSearch(new LogQueue());

        Document html = renderHTMLPage(FIND_SPAM_REFERENCE);

        assertEquals("No page matches the keywords.", html.select("#antispamFindNoMatch").text());
        assertTrue(html.select("#antispamKeywordMatches").isEmpty(), html.html());
    }

    private void finishSearch(LogQueue log)
    {
        JobStatus jobStatus = mock(JobStatus.class);
        when(jobStatus.getState()).thenReturn(JobStatus.State.FINISHED);
        when(jobStatus.getEndDate()).thenReturn(new Date());
        SpamScanRequest request = new SpamScanRequest();
        request.setAllKeywords(true);
        when(jobStatus.getRequest()).thenReturn(request);
        when(jobStatus.getLogTail()).thenReturn(log);
        when(this.antiSpamScriptService.getCurrentSearchJobStatus()).thenReturn(jobStatus);
    }

    private void submit(String scope)
    {
        this.stubRequest.put("findSpam", "Find Spam");
        this.stubRequest.put("scope", scope);
        this.stubRequest.put("form_token", "token");
    }

    private DocumentReference createUser(String name, int active) throws Exception
    {
        DocumentReference reference = new DocumentReference("xwiki", "XWiki", name);
        XWikiDocument document = new XWikiDocument(reference);
        document.newXObject(new LocalDocumentReference("XWiki", "XWikiUsers"), this.context).setIntValue("active",
            active);
        this.xwiki.saveDocument(document, this.context);
        return reference;
    }

    private List<String> recordRedirects()
    {
        List<String> redirects = new ArrayList<>();
        this.context.setResponse(new XWikiServletResponseStub(new HttpServletResponseStub()
        {
            @Override
            public void sendRedirect(String location)
            {
                redirects.add(location);
            }
        }));
        return redirects;
    }
}
