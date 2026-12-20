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

import java.util.ArrayList;
import java.util.Date;
import java.util.List;

import org.jsoup.nodes.Document;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.contrib.antispam.script.AntiSpamScriptService;
import org.xwiki.csrf.script.CSRFTokenScriptService;
import org.xwiki.eventstream.query.SimpleEventQuery;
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

import com.xpn.xwiki.doc.XWikiDocument;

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

    private static final DocumentReference CONFIG_REFERENCE =
        new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "AntiSpamConfig");

    private static final DocumentReference CONFIG_CLASS_REFERENCE =
        new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "AntiSpamConfigClass");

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

        loadPage(CONFIG_CLASS_REFERENCE);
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
    void cleanUpAsksForAConfirmation() throws Exception
    {
        DocumentReference spammerReference = new DocumentReference("xwiki", "XWiki", "Spammer");
        when(this.antiSpamScriptService.getDisabledSpammers(30)).thenReturn(List.of(spammerReference));
        setInactiveUserDeletionDelay(10);
        when(this.antiSpamScriptService.getInactiveAuthors(30, false, 1000)).thenReturn(
            List.of(new DocumentReference("xwiki", "XWiki", "Inactive1"),
                new DocumentReference("xwiki", "XWiki", "Inactive2")));
        this.stubRequest.put("cleanUp", "Clean Up Now");
        this.stubRequest.put("form_token", "token");

        Document html = renderHTMLPage(CLEANUP_REFERENCE);

        // Nothing is deleted before the confirmation, which sums up what is deleted.
        verify(this.antiSpamScriptService, never()).cleanUp();
        assertTrue(html.select("#cleanup").isEmpty(), html.html());
        assertEquals("Cleaning up now deletes for good the user disabled as a spammer listed above, with the history "
            + "of their profile and their events, and moves the 2 inactive users listed above to the recycle bin. "
            + "Deleting the users disabled as spammers cannot be undone.", html.select("#cleanupConfirmation p").text());
        assertEquals("post", html.select("#cleanupConfirmationForm").attr("method"));
        assertEquals("token", html.select("#cleanupConfirmationForm input[name=form_token]").attr("value"));
        assertEquals("Clean Up", html.select("#cleanupConfirmationForm input[name=confirmCleanUp]").val());
        assertEquals("/xwiki/bin/view/AntiSpam/Code/Cleanup", html.select("#cleanupConfirmation a").attr("href"));

        // Only inactive users, then nobody to delete.
        when(this.antiSpamScriptService.getDisabledSpammers(30)).thenReturn(List.of());
        assertEquals("Cleaning up now moves the 2 inactive users listed above to the recycle bin.",
            renderHTMLPage(CLEANUP_REFERENCE).select("#cleanupConfirmation p").text());
        setInactiveUserDeletionDelay(0);
        assertEquals("Cleaning up now deletes nobody, since no user is to be deleted yet.",
            renderHTMLPage(CLEANUP_REFERENCE).select("#cleanupConfirmation p").text());
    }

    @Test
    void cleanUp() throws Exception
    {
        this.stubRequest.put("confirmCleanUp", "Clean Up");
        this.stubRequest.put("form_token", "token");

        Document html = renderHTMLPage(CLEANUP_REFERENCE);

        verify(this.antiSpamScriptService).cleanUp();
        assertTrue(html.select("#cleanup").isEmpty(), html.html());
        assertTrue(html.select("#cleanupConfirmation").isEmpty(), html.html());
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
        // The profile of the spammer and their events are deleted with them.
        this.xwiki.saveDocument(new XWikiDocument(spammerReference), this.context);
        SimpleEventQuery query = mock(SimpleEventQuery.class);
        SimpleEventQuery spammerQuery = mock(SimpleEventQuery.class);
        when(this.antiSpamScriptService.createEventQuery()).thenReturn(query);
        when(query.eq("user", "xwiki:XWiki.Spammer [[x]]")).thenReturn(spammerQuery);
        when(this.antiSpamScriptService.countEvents(spammerQuery)).thenReturn(4L);

        Document html = renderHTMLPage(CLEANUP_REFERENCE);

        assertEquals("Users disabled as spammers deleted by the next cleanup (1)",
            html.select("#antispamUsersToDelete").text());
        assertEquals(List.of("xwiki:XWiki.Spammer [[x]]", "changes"),
            html.select("#antispamUsersToDeleteList a").eachText());
        assertEquals("xwiki:XWiki.Spammer [[x]]: their profile with its 1 revision, and their 4 events (changes)",
            html.select("#antispamUsersToDeleteList li").text());
        assertEquals("their profile with its 1 revision, and their 4 events",
            html.select("#antispamUsersToDeleteList .antispam-user-deletion").text());
        assertEquals("/xwiki/bin/view/AntiSpam/?findTab=user&user=xwiki%3AXWiki.Spammer%20%5B%5Bx%5D%5D"
            + "#antispamUserTabPane", html.select("#antispamUsersToDeleteList a.antispam-user-changes").attr("href"));
        assertEquals("Users disabled as spammers kept until they're deleted with their changes (1)",
            html.select("#antispamUsersToConfirm").text());
        assertEquals(List.of("xwiki:XWiki.Contributor <b>y</b>", "changes"),
            html.select("#antispamUsersToConfirmList a").eachText());
        assertTrue(html.select("#antispamUsersToConfirmList .antispam-user-deletion").isEmpty(), html.html());
        // They're deleted with their changes from the "Find a user's changes" tab of the AntiSpam home page, which
        // works for the users disabled before the spam log existed too.
        assertEquals("/xwiki/bin/view/AntiSpam/?findTab=user&user=xwiki%3AXWiki.Contributor%20%3Cb%3Ey%3C%2Fb%3E"
            + "#antispamUserTabPane", html.select("#antispamUsersToConfirmList a.antispam-user-changes").attr("href"));
        assertTrue(html.select("a:contains(Spam Log)").isEmpty());
        assertTrue(html.select("b").isEmpty(), html.html());
        // The inactive users aren't deleted by default.
        assertEquals("None: the deletion of the inactive users isn't enabled in the AntiSpam configuration.",
            html.select("#antispamInactiveUsersToDelete + p").text());
    }

    @Test
    void listTheInactiveUsersToDelete() throws Exception
    {
        // The users listed by "Find Inactive Users", for at least 30 days, except the users disabled as spammers.
        setInactiveUserDeletionDelay(40);
        DocumentReference spammerReference = new DocumentReference("xwiki", "XWiki", "Spammer");
        when(this.antiSpamScriptService.getDisabledSpammers(30)).thenReturn(List.of(spammerReference));
        List<DocumentReference> inactiveReferences = new ArrayList<>();
        for (int i = 1; i <= 25; i++) {
            inactiveReferences.add(new DocumentReference("xwiki", "XWiki", "Inactive" + i));
        }
        List<DocumentReference> foundReferences = new ArrayList<>(inactiveReferences);
        foundReferences.add(spammerReference);
        when(this.antiSpamScriptService.getInactiveAuthors(40, false, 1000)).thenReturn(foundReferences);

        Document html = renderHTMLPage(CLEANUP_REFERENCE);

        assertEquals("Inactive users moved to the recycle bin by the next cleanup (25)",
            html.select("#antispamInactiveUsersToDelete").text());
        assertEquals("They can be restored from the recycle bin.",
            html.select("#antispamInactiveUsersToDelete + p").text());
        // The list isn't in the paragraph of the sentence, where it fails to render as inline HTML.
        assertTrue(html.select("#antispamInactiveUsersToDelete + p br").isEmpty(), html.html());
        assertEquals(inactiveReferences.stream().map(Object::toString).toList(),
            html.select("#antispamInactiveUsersToDeleteList a").eachText());
        // They can be restored, so only their profile is listed.
        assertTrue(html.select("#antispamInactiveUsersToDeleteList .antispam-user-changes").isEmpty(), html.html());
        // Only the first ones are displayed, the others on demand.
        assertEquals(20, html.select("#antispamInactiveUsersToDeleteList > ul > li").size());
        assertEquals("Show the 5 other users",
            html.select("#antispamInactiveUsersToDeleteList .antispam-cleanup-more-users summary").text());
        assertEquals(5, html.select("#antispamInactiveUsersToDeleteList .antispam-cleanup-more-users li").size());
    }

    @Test
    void cleanUpWithInvalidToken() throws Exception
    {
        // Neither the confirmation nor the cleanup, which deletes for good, happens without a valid token.
        this.stubRequest.put("cleanUp", "Clean Up Now");
        this.stubRequest.put("form_token", "invalid");

        Document html = renderHTMLPage(CLEANUP_REFERENCE);

        assertTrue(html.select("#cleanupConfirmation").isEmpty(), html.html());
        assertFalse(html.select("#cleanup").isEmpty(), html.html());

        this.stubRequest.put("confirmCleanUp", "Clean Up");
        assertFalse(renderHTMLPage(CLEANUP_REFERENCE).select("#cleanup").isEmpty());
        this.stubRequest.put("form_token", "");
        assertFalse(renderHTMLPage(CLEANUP_REFERENCE).select("#cleanup").isEmpty());

        verify(this.antiSpamScriptService, never()).cleanUp();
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

    private void setInactiveUserDeletionDelay(int delay) throws Exception
    {
        XWikiDocument config = loadPage(CONFIG_REFERENCE);
        config.getXObject(CONFIG_CLASS_REFERENCE).setIntValue("inactiveUserDeletionDelay", delay);
        this.xwiki.saveDocument(config, this.context);
    }
}
