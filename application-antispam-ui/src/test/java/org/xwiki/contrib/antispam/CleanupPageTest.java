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
import org.xwiki.logging.LogQueue;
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
 * Page test for the document {@code AntiSpam.Cleanup}.
 *
 * @version $Id$
 */
@HTML50ComponentList
@XWikiSyntax21ComponentList
class CleanupPageTest extends PageTest
{
    private static final DocumentReference CLEANUP_REFERENCE = new DocumentReference("xwiki", "AntiSpam", "Cleanup");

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
        assertTrue(html.select("#cleanupResult").isEmpty(), html.html());
        verify(this.antiSpamScriptService, never()).cleanUp();
    }

    @Test
    void cleanUp() throws Exception
    {
        this.request.put("cleanUp", "Clean Up Now");
        this.request.put("form_token", "token");

        Document html = renderHTMLPage(CLEANUP_REFERENCE);

        verify(this.antiSpamScriptService).cleanUp();
        assertTrue(html.select("#cleanup").isEmpty(), html.html());
        assertTrue(html.text().contains("Cleaning up..."), html.text());
    }

    @Test
    void cleanUpWithInvalidToken() throws Exception
    {
        this.request.put("cleanUp", "Clean Up Now");
        this.request.put("form_token", "invalid");

        Document html = renderHTMLPage(CLEANUP_REFERENCE);

        verify(this.antiSpamScriptService, never()).cleanUp();
        assertFalse(html.select("#cleanup").isEmpty(), html.html());
    }

    @Test
    void displayLastCleanupMessages() throws Exception
    {
        String special = "{{/html}}{{info}}x{{/info}}<b>y</b>";
        LogQueue log = new LogQueue();
        log.info("User [{}] has been removed.", special);
        log.error("Failed");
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
