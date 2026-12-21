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
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Page test for the document {@code AntiSpam.Code.Cleanup}.
 *
 * @version $Id$
 */
@HTML50ComponentList
@XWikiSyntax21ComponentList
class CleanupPageTest extends PageTest
{
    private static final DocumentReference CLEANUP_REFERENCE = new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "Cleanup");

    private AntiSpamScriptService antiSpamScriptService;

    @BeforeEach
    void setUp() throws Exception
    {
        this.antiSpamScriptService = mock(AntiSpamScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "antispam", this.antiSpamScriptService);
        Job job = mock(Job.class);
        JobStatus jobStatus = mock(JobStatus.class);
        when(job.getStatus()).thenReturn(jobStatus);
        when(this.antiSpamScriptService.cleanUp()).thenReturn(job);

        CSRFTokenScriptService csrfScriptService = mock(CSRFTokenScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "csrf", csrfScriptService);
        when(csrfScriptService.getToken()).thenReturn("token");
        when(csrfScriptService.isTokenValid("token")).thenReturn(true);

        loadPage(CLEANUP_REFERENCE);
    }

    @Test
    void displayForm() throws Exception
    {
        Document html = renderHTMLPage(CLEANUP_REFERENCE);

        assertEquals("token", html.select("#cleanup input[name=form_token]").attr("value"));
        assertEquals("btn btn-danger", html.select("#cleanup input[name=cleanUp]").attr("class"));
        assertTrue(html.select("#cleanupResult").isEmpty(), html.html());
        verify(this.antiSpamScriptService, never()).cleanUp();
    }

    @Test
    void cleanUp() throws Exception
    {
        this.stubRequest.put("cleanUp", "Clean Up Now");
        this.stubRequest.put("form_token", "token");

        Document html = renderHTMLPage(CLEANUP_REFERENCE);

        verify(this.antiSpamScriptService).cleanUp();
        assertTrue(html.select("#cleanup").isEmpty(), html.html());
        assertTrue(html.text().contains("Cleaning up..."), html.text());
        // Once done, the page is reloaded to display the results of the cleanup.
        assertEquals("/xwiki/bin/view/AntiSpam/Code/Cleanup", html.select(".antispam-job-running").attr("data-done-url"));
    }

    @Test
    void listTheUsersToDelete() throws Exception
    {
        // The spammers are deleted after 30 days when the configuration doesn't say otherwise, for good when their
        // profile is their only contribution, the others being kept until they're deleted with their changes.
        DocumentReference spammerReference = new DocumentReference("xwiki", "XWiki", "Spammer [[x]]");
        DocumentReference contributorReference = new DocumentReference("xwiki", "XWiki", "Contributor <b>y</b>");
        when(this.antiSpamScriptService.getDisabledSpammers(30))
            .thenReturn(List.of(spammerReference, contributorReference));
        when(this.antiSpamScriptService.hasContributedOutsideProfile(contributorReference)).thenReturn(true);

        Document html = renderHTMLPage(CLEANUP_REFERENCE);

        assertEquals("Users disabled as spammers deleted by the next cleanup",
            html.select("#antispamUsersToDelete").text());
        assertEquals(List.of("xwiki:XWiki.Spammer [[x]]"), html.select("#antispamUsersToDeleteList a").eachText());
        assertEquals("Users disabled as spammers kept until they're deleted with their changes",
            html.select("#antispamUsersToConfirm").text());
        assertEquals(List.of("xwiki:XWiki.Contributor <b>y</b>", "changes"),
            html.select("#antispamUsersToConfirmList a").eachText());
        // They're deleted with their changes from the "Find a user's changes" tab of the AntiSpam home page, which
        // works for the users disabled before the spam log existed too.
        assertEquals("/xwiki/bin/view/AntiSpam/?findTab=user&user=xwiki%3AXWiki.Contributor%20%3Cb%3Ey%3C%2Fb%3E"
            + "#antispamUserTabPane", html.select("#antispamUsersToConfirmList a.antispam-user-changes").attr("href"));
        assertTrue(html.select("a:contains(Spam Log)").isEmpty());
    }

    @Test
    void cleanUpWithInvalidToken() throws Exception
    {
        this.stubRequest.put("cleanUp", "Clean Up Now");
        this.stubRequest.put("form_token", "invalid");

        Document html = renderHTMLPage(CLEANUP_REFERENCE);

        verify(this.antiSpamScriptService, never()).cleanUp();
        assertFalse(html.select("#cleanup").isEmpty(), html.html());
    }

    @Test
    void displayLastCleanupMessages() throws Exception
    {
        String special = "{{/html}}{{info}}x{{/info}}<b>y</b>";
        LogQueue log = new LogQueue();
        log.add(new LogEvent(new TranslationMarker("job.log.begin"), LogLevel.INFO, "Starting job", null, null));
        log.info("User [{}] has been removed.", special);
        log.warn("SQL Warning Code: {}, SQLState: {}", -1100, "02000");
        log.warn("no data");
        log.error("Failed");
        // A stored job status has lost the translation keys.
        log.info("Finished job of type [{}] with identifier [{}]", "antispamCleanup", "antispamCleanup");
        JobStatus jobStatus = mock(JobStatus.class);
        when(jobStatus.getState()).thenReturn(JobStatus.State.FINISHED);
        when(jobStatus.getEndDate()).thenReturn(new Date());
        when(jobStatus.getLogTail()).thenReturn(log);
        when(this.antiSpamScriptService.getCurrentCleanupJobStatus()).thenReturn(jobStatus);

        Document html = renderHTMLPage(CLEANUP_REFERENCE);

        assertTrue(html.select("b").isEmpty(), html.html());
        assertEquals(List.of("User [" + special + "] has been removed.", "Failed"),
            html.select("#cleanupResult li").eachText());
        assertEquals("log-item log-item-error", html.select("#cleanupResult li").get(1).className());
        assertFalse(html.select("#cleanup").isEmpty(), html.html());
    }
}
