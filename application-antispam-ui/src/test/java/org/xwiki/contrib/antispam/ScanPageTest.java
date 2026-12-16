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

import java.util.Date;
import java.util.List;

import org.jsoup.nodes.Document;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.xwiki.contrib.antispam.internal.SpamScanRequest;
import org.xwiki.contrib.antispam.script.AntiSpamScriptService;
import org.xwiki.csrf.script.CSRFTokenScriptService;
import org.xwiki.job.Job;
import org.xwiki.job.event.status.JobStatus;
import org.xwiki.logging.LogLevel;
import org.xwiki.logging.LogQueue;
import org.xwiki.logging.event.LogEvent;
import org.xwiki.logging.marker.TranslationMarker;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.script.service.ScriptService;
import org.xwiki.test.page.HTML50ComponentList;
import org.xwiki.test.page.PageTest;
import org.xwiki.test.page.XWikiSyntax21ComponentList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Page test for the document {@code AntiSpam.Code.Scan}.
 *
 * @version $Id$
 */
@HTML50ComponentList
@XWikiSyntax21ComponentList
class ScanPageTest extends PageTest
{
    private static final DocumentReference SCAN_REFERENCE = new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "Scan");

    private static final long DAY = 24L * 60 * 60 * 1000;

    private AntiSpamScriptService antiSpamScriptService;

    private CSRFTokenScriptService csrfScriptService;

    @BeforeEach
    void setUp() throws Exception
    {
        this.antiSpamScriptService = mock(AntiSpamScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "antispam", this.antiSpamScriptService);
        Job job = mock(Job.class);
        JobStatus jobStatus = mock(JobStatus.class);
        when(job.getStatus()).thenReturn(jobStatus);
        when(this.antiSpamScriptService.scan(any(), anyBoolean())).thenReturn(job);

        this.csrfScriptService = mock(CSRFTokenScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "csrf", this.csrfScriptService);
        when(this.csrfScriptService.getToken()).thenReturn("token");
        when(this.csrfScriptService.isTokenValid("token")).thenReturn(true);

        loadPage(SCAN_REFERENCE);
    }

    @Test
    void displayForm() throws Exception
    {
        Document html = renderHTMLPage(SCAN_REFERENCE);

        // The introduction says which spam isn't handled automatically.
        assertTrue(html.selectFirst("p").text().contains("The authors of the spam found are disabled, unless they're "
            + "protected or the spam was already in the page before their change (in which cases the spam is logged as "
            + "to review)"), html.html());
        assertEquals("token", html.select("#scan input[name=form_token]").attr("value"));
        assertEquals("changes", html.select("#scan input[name=scope][checked]").attr("value"));
        // The scopes are a group of radio buttons, without a definition list missing its definitions.
        assertEquals("Pages", html.select("#scan fieldset.antispam-scope > legend").text());
        assertEquals(List.of("changes", "profiles", "all"),
            html.select("#scan fieldset.antispam-scope input[name=scope]").eachAttr("value"));
        assertTrue(html.select("#scan dl").isEmpty(), html.html());
        // The buttons use the standard XWiki styles.
        assertEquals("btn btn-primary", html.select("#scan input[name=scan]").attr("class"));
        // The searches for spam by keywords are done from the home page.
        assertTrue(html.select("#scan textarea").isEmpty(), html.html());
        assertEquals("/xwiki/bin/view/AntiSpam/Code/Scan", html.select("#scan").attr("action"));
        verify(this.antiSpamScriptService, never()).scan(any(), anyBoolean());
    }

    @Test
    void scanRecentChanges() throws Exception
    {
        submit("changes");
        this.stubRequest.put("days", "3");
        long before = System.currentTimeMillis();

        Document html = renderHTMLPage(SCAN_REFERENCE);

        ArgumentCaptor<Date> sinceCaptor = ArgumentCaptor.forClass(Date.class);
        verify(this.antiSpamScriptService).scan(sinceCaptor.capture(), eq(false));
        long since = sinceCaptor.getValue().getTime();
        assertTrue(since >= before - 3 * DAY && since <= System.currentTimeMillis() - 3 * DAY, sinceCaptor.getValue()
            .toString());
        assertTrue(html.select("#scan").isEmpty(), html.html());
        assertTrue(html.text().contains("Scanning..."), html.text());
        // Once done, the page is reloaded to display the results of the scan.
        assertEquals("/xwiki/bin/view/AntiSpam/Code/Scan", html.select(".antispam-job-running").attr("data-done-url"));
    }

    @Test
    void scanRecentChangesWithInvalidNumberOfDays() throws Exception
    {
        submit("changes");
        this.stubRequest.put("days", "{{/html}}");
        long before = System.currentTimeMillis();

        renderHTMLPage(SCAN_REFERENCE);

        ArgumentCaptor<Date> sinceCaptor = ArgumentCaptor.forClass(Date.class);
        verify(this.antiSpamScriptService).scan(sinceCaptor.capture(), eq(false));
        assertTrue(sinceCaptor.getValue().getTime() >= before - 7 * DAY, sinceCaptor.getValue().toString());
    }

    @Test
    void scanAllProfiles() throws Exception
    {
        submit("profiles");

        renderHTMLPage(SCAN_REFERENCE);

        verify(this.antiSpamScriptService).scan(null, true);
    }

    @Test
    void scanAllPages() throws Exception
    {
        submit("all");

        renderHTMLPage(SCAN_REFERENCE);

        verify(this.antiSpamScriptService).scan(null, false);
    }

    @Test
    void displayLastScanMessages() throws Exception
    {
        String special = "{{/html}}{{info}}x{{/info}}<b>y</b>";
        DocumentReference pageReference = new DocumentReference("xwiki", "Space", "Page <i>z</i>");
        LogQueue log = new LogQueue();
        log.add(new LogEvent(new TranslationMarker("job.log.begin"), LogLevel.INFO, "Starting job", null, null));
        log.info("The keywords match [{}], last modified by [{}]", special, "xwiki:XWiki.Author");
        log.warn("Found spam in [{}]", pageReference);
        // A stored job status has lost the translation keys.
        log.info("Finished job of type [{}] with identifier [{}]", "antispamScan", "antispamScan");
        JobStatus jobStatus = mock(JobStatus.class);
        when(jobStatus.getState()).thenReturn(JobStatus.State.FINISHED);
        when(jobStatus.getEndDate()).thenReturn(new Date());
        SpamScanRequest request = new SpamScanRequest();
        request.setProfilesOnly(true);
        when(jobStatus.getRequest()).thenReturn(request);
        when(jobStatus.getLogTail()).thenReturn(log);
        when(this.antiSpamScriptService.getCurrentScanJobStatus()).thenReturn(jobStatus);

        Document html = renderHTMLPage(SCAN_REFERENCE);

        assertTrue(html.select("b, i").isEmpty(), html.html());
        assertTrue(html.select("#scanLastRun").text().startsWith("Last scan of all the user profiles, finished on "),
            html.html());
        // The messages of the job framework are skipped, and the pages found are linked.
        assertEquals(List.of("The keywords match [" + special + "], last modified by [xwiki:XWiki.Author]",
            "Found spam in [xwiki:Space.Page <i>z</i>]"), html.select("#scanResult li").eachText());
        assertEquals("/xwiki/bin/view/Space/Page%20%3Ci%3Ez%3C%2Fi%3E",
            html.select("#scanResult li a").attr("href"));
        assertEquals("log-item log-item-warn", html.select("#scanResult li").get(1).className());
        // The form is displayed to start another scan.
        assertFalse(html.select("#scan").isEmpty(), html.html());
    }

    @Test
    void scanWhileAnotherScanRuns() throws Exception
    {
        JobStatus jobStatus = mock(JobStatus.class);
        when(jobStatus.getState()).thenReturn(JobStatus.State.RUNNING);
        when(jobStatus.getRequest()).thenReturn(new SpamScanRequest());
        when(this.antiSpamScriptService.getCurrentScanJobStatus()).thenReturn(jobStatus);
        submit("all");

        Document html = renderHTMLPage(SCAN_REFERENCE);

        verify(this.antiSpamScriptService, never()).scan(any(), anyBoolean());
        assertTrue(html.select(".warningmessage").text().startsWith("Another scan is already running, so yours "
            + "hasn't been started"), html.html());
    }

    @Test
    void scanWithInvalidToken() throws Exception
    {
        submit("all", "invalid");

        Document html = renderHTMLPage(SCAN_REFERENCE);

        verify(this.antiSpamScriptService, never()).scan(any(), anyBoolean());
        assertFalse(html.select("#scan").isEmpty(), html.html());
    }

    private void submit(String scope)
    {
        submit(scope, "token");
    }

    private void submit(String scope, String token)
    {
        this.stubRequest.put("scan", "Scan");
        this.stubRequest.put("scope", scope);
        this.stubRequest.put("form_token", token);
    }
}
