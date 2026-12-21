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
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Set;

import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.container.servlet.HttpServletResponseStub;
import org.xwiki.contrib.antispam.script.AntiSpamScriptService;
import org.xwiki.csrf.script.CSRFTokenScriptService;
import org.xwiki.eventstream.query.SimpleEventQuery;
import org.xwiki.job.event.status.JobStatus;
import org.xwiki.logging.LogLevel;
import org.xwiki.logging.tail.LogTail;
import org.xwiki.job.Job;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.script.ModelScriptService;
import org.xwiki.rendering.internal.macro.include.IncludeMacro;
import org.xwiki.rendering.internal.macro.message.ErrorMessageMacro;
import org.xwiki.rendering.internal.macro.message.InfoMessageMacro;
import org.xwiki.rendering.internal.macro.message.SuccessMessageMacro;
import org.xwiki.script.service.ScriptService;
import org.xwiki.security.authorization.Right;
import org.xwiki.test.annotation.ComponentList;
import org.xwiki.test.page.HTML50ComponentList;
import org.xwiki.test.page.PageTest;
import org.xwiki.test.page.XWikiSyntax21ComponentList;
import org.xwiki.user.internal.document.CurrentUserReferenceResolver;

import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;
import com.xpn.xwiki.web.XWikiServletResponseStub;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Page test for the document {@code AntiSpam.Code.LogEntrySheet}, which displays an entry of the spam log and records its
 * review.
 *
 * @version $Id$
 */
@ComponentList({
    InfoMessageMacro.class,
    ErrorMessageMacro.class,
    SuccessMessageMacro.class,
    CurrentUserReferenceResolver.class,
    ModelScriptService.class,
    IncludeMacro.class,
    TestLiveDataMacro.class
})
@HTML50ComponentList
@XWikiSyntax21ComponentList
class LogEntrySheetPageTest extends PageTest
{
    private static final DocumentReference SHEET_REFERENCE =
        new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "LogEntrySheet");

    private static final DocumentReference LOG_ENTRY_CLASS_REFERENCE =
        new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "LogEntryClass");

    private static final String SPECIAL_TEXT = "{{/html}}{{info}}x{{/info}}<b>y</b>";

    private static final String STATUS = "status";

    private AntiSpamScriptService antiSpamScriptService;

    @BeforeEach
    void setUp() throws Exception
    {
        this.antiSpamScriptService = mock(AntiSpamScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "antispam", this.antiSpamScriptService);
        CSRFTokenScriptService csrfScriptService = mock(CSRFTokenScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "csrf", csrfScriptService);
        when(csrfScriptService.getToken()).thenReturn("token");
        when(csrfScriptService.isTokenValid("token")).thenReturn(true);

        loadPage(LOG_ENTRY_CLASS_REFERENCE);
        loadPage(new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "AuthorDeletionMacros"));
        // The sheet is tested by displaying it with the entry in its own document.
        XWikiDocument sheet = loadPage(SHEET_REFERENCE);
        BaseObject entry = sheet.newXObject(LOG_ENTRY_CLASS_REFERENCE, this.context);
        entry.setDateValue("date", new Date());
        entry.setStringValue("author", "xwiki:XWiki." + SPECIAL_TEXT);
        entry.setStringValue("document", "xwiki:Sandbox." + SPECIAL_TEXT);
        entry.setStringValue("reason", "keywords");
        entry.setStringValue("source", "scan");
        entry.setLargeStringValue("matches", SPECIAL_TEXT + " = [...around " + SPECIAL_TEXT + "...]");
        entry.setStringValue(STATUS, "to_review");
        this.xwiki.saveDocument(sheet, this.context);
        this.xwiki.saveDocument(new XWikiDocument(new DocumentReference("xwiki", "XWiki", SPECIAL_TEXT)),
            this.context);
    }

    @Test
    void displayEntry() throws Exception
    {
        Document html = render();

        assertTrue(html.select(".xwikirenderingerror").isEmpty(), html.html());
        assertTrue(html.select(".box.infomessage").isEmpty(), html.html());
        assertTrue(html.select("b").isEmpty(), html.html());
        String text = html.text();
        assertTrue(text.contains(SPECIAL_TEXT + " = [...around " + SPECIAL_TEXT + "...]"), text);
        // Only the existing pages are linked, and only the users who can edit the entry can review it.
        assertTrue(html.select("a").stream().map(Element::text).anyMatch(("xwiki:XWiki." + SPECIAL_TEXT)::equals),
            html.html());
        assertTrue(html.select("a").stream().map(Element::text).noneMatch(("xwiki:Sandbox." + SPECIAL_TEXT)::equals),
            html.html());
        assertTrue(html.select("#spamLogEntryReview").isEmpty(), html.html());
        // The long words (e.g. of the review note) wrap instead of overflowing the content column.
        assertEquals("overflow-wrap: anywhere;", html.select("#spamLogEntryProperties").attr("style"));
        // Its author added the spam.
        assertTrue(html.select("#spamLogEntryAddedEarlier").isEmpty(), html.html());
    }

    @Test
    void displayTheSpamAddedBeforeTheChangeOfItsAuthor() throws Exception
    {
        XWikiDocument sheet = this.xwiki.getDocument(SHEET_REFERENCE, this.context);
        sheet.getXObject(LOG_ENTRY_CLASS_REFERENCE).setIntValue("addedEarlier", 1);
        this.xwiki.saveDocument(sheet, this.context);

        Document html = render();

        // Confirming the spam would delete an author who may not have added it.
        assertTrue(html.select("b").isEmpty(), html.html());
        String warning = html.select("#spamLogEntryAddedEarlier").text();
        assertTrue(warning.startsWith("This spam was already in the page before the change of xwiki:XWiki."
            + SPECIAL_TEXT + ", who may not have added it."), html.html());
        assertTrue(warning.endsWith("Confirming the spam here deletes xwiki:XWiki." + SPECIAL_TEXT + "."), warning);

        // A protected author, e.g. an administrator, isn't deleted when the spam is confirmed.
        when(this.antiSpamScriptService.isProtectedUser(any(), any())).thenReturn(true);
        warning = render().select("#spamLogEntryAddedEarlier").text();
        assertTrue(warning.endsWith("then remove by hand the spam left in the page."), warning);
    }

    @Test
    void review() throws Exception
    {
        allowEdit();
        this.stubRequest.put("review", "Save the review");
        this.stubRequest.put("form_token", "token");
        this.stubRequest.put(STATUS, "not_spam");
        this.stubRequest.put("note", "Legitimate support " + SPECIAL_TEXT);

        Document html = render();

        assertTrue(html.text().contains("The review has been saved."), html.text());
        BaseObject entry = this.xwiki.getDocument(SHEET_REFERENCE, this.context).getXObject(LOG_ENTRY_CLASS_REFERENCE);
        assertEquals("not_spam", entry.getStringValue(STATUS));
        assertEquals("Legitimate support " + SPECIAL_TEXT, entry.getLargeStringValue("reviewNote"));
        assertEquals("xwiki:XWiki.Admin", entry.getStringValue("reviewer"));
        assertNotNull(entry.getDateValue("reviewDate"));
        assertEquals("not_spam", html.select("#spamLogEntryReview input[checked]").attr("value"));
        assertTrue(html.select("b").isEmpty(), html.html());
        // The status radio buttons are a group named after its label, described by its hint.
        Element statusGroup = html.select("#spamLogEntryReview [role=radiogroup]").first();
        assertEquals(3, statusGroup.select("input[type=radio][name=status]").size());
        assertEquals("Status", html.getElementById(statusGroup.attr("aria-labelledby")).text());
        assertTrue(html.getElementById(statusGroup.attr("aria-describedby")).text().startsWith("Confirming the spam"));
    }

    @Test
    void reviewWithInvalidToken() throws Exception
    {
        allowEdit();
        this.stubRequest.put("review", "Save the review");
        this.stubRequest.put("form_token", "invalid");
        this.stubRequest.put(STATUS, "spam");

        Document html = render();

        assertTrue(html.text().contains("the request has expired"), html.text());
        assertEquals(Arrays.asList("to_review"), Arrays.asList(this.xwiki.getDocument(SHEET_REFERENCE, this.context)
            .getXObject(LOG_ENTRY_CLASS_REFERENCE).getStringValue(STATUS)));
    }

    @Test
    void confirmSpamListsWhatWillBeDeleted() throws Exception
    {
        allowEdit();
        mockSpammer();

        Document html = confirmSpam(false);

        // Nothing is deleted nor recorded before the confirmation.
        verify(this.antiSpamScriptService, never()).purgeAuthors(any());
        assertEquals("to_review", this.xwiki.getDocument(SHEET_REFERENCE, this.context)
            .getXObject(LOG_ENTRY_CLASS_REFERENCE).getStringValue(STATUS));
        // The same details as when deleting authors from the AntiSpam home page: what happens to each page, and the
        // events listed.
        Element purge = html.selectFirst("#spamLogEntryPurge");
        assertNotNull(purge, html.html());
        assertEquals("xwiki:XWiki.Spammer", purge.select(".antispam-author-to-delete h2").text());
        assertEquals(List.of("User profile", "Pages deleted (1)", "Pages reverted (1)",
            "Pages kept, to clean by hand (1)", "Events (2)"), purge.select("h3").eachText());
        assertEquals("xwiki:Sandbox.Spam", purge.select(".antispam-deleted-pages a").text());
        assertEquals("xwiki:Main.Reverted", purge.select(".antispam-reverted-pages a").text());
        assertEquals("/xwiki/bin/view/Main/Shared?viewer=history",
            purge.select(".antispam-pages-to-clean-by-hand a").attr("href"));
        assertEquals("spamLogEntryAuthorEvents", purge.select(".test-livedata").attr("data-id"));
        assertEquals("user=xwiki%3AXWiki.Spammer", purge.select(".test-livedata").attr("data-sourceparameters"));
        assertTrue(purge.select(".antispam-limit-reached").isEmpty(), purge.html());
        assertEquals("Spam " + SPECIAL_TEXT, html.select("#spamLogEntryPurge input[name=note]").val());
        assertEquals("spam", html.select("#spamLogEntryPurge input[name=status]").val());
        assertTrue(html.select("#spamLogEntryReview").isEmpty(), html.html());
        assertTrue(html.select("b").isEmpty(), html.html());

        // Without events, none is listed.
        when(this.antiSpamScriptService.countEvents(any())).thenReturn(0L);
        html = confirmSpam(false);
        assertEquals("No event in the activity stream.", html.select("#spamLogEntryPurge .noitems").text());
        assertTrue(html.select(".test-livedata").isEmpty(), html.html());
    }

    @Test
    void confirmSpamPurgesItsAuthor() throws Exception
    {
        allowEdit();
        DocumentReference spammerReference = mockSpammer();
        when(this.antiSpamScriptService.purgeAuthors(List.of(spammerReference))).thenReturn(mock(Job.class));
        List<String> redirects = recordRedirects();

        confirmSpam(true);

        verify(this.antiSpamScriptService).purgeAuthors(List.of(spammerReference));
        assertEquals("spam", this.xwiki.getDocument(SHEET_REFERENCE, this.context)
            .getXObject(LOG_ENTRY_CLASS_REFERENCE).getStringValue(STATUS));
        // Reloading the page displaying the deletion doesn't send the form again.
        assertEquals(List.of("/xwiki/bin/view/AntiSpam/Code/LogEntrySheet?purged=true"), redirects);
    }

    @Test
    void confirmSpamWhileOtherAuthorsAreBeingDeleted() throws Exception
    {
        allowEdit();
        DocumentReference spammerReference = mockSpammer();
        // Only one deletion runs at a time.
        when(this.antiSpamScriptService.purgeAuthors(List.of(spammerReference))).thenReturn(null);
        List<String> redirects = recordRedirects();

        Document html = confirmSpam(true);

        // The spam isn't confirmed, since its author hasn't been deleted.
        assertEquals("The review hasn't been saved since other spam authors are being deleted. Please try again once "
            + "it's done.", html.select(".errormessage").text());
        assertEquals("to_review", this.xwiki.getDocument(SHEET_REFERENCE, this.context)
            .getXObject(LOG_ENTRY_CLASS_REFERENCE).getStringValue(STATUS));
        assertTrue(redirects.isEmpty());
    }

    @Test
    void displayThePurgeOfTheAuthor() throws Exception
    {
        allowEdit();
        JobStatus jobStatus = mock(JobStatus.class);
        when(jobStatus.getState()).thenReturn(JobStatus.State.RUNNING);
        LogTail logTail = mock(LogTail.class);
        when(jobStatus.getLogTail()).thenReturn(logTail);
        when(this.antiSpamScriptService.getCurrentPurgeJobStatus()).thenReturn(jobStatus);
        this.stubRequest.put("purged", "true");

        Document html = render();
        assertEquals("/xwiki/bin/view/AntiSpam/Code/LogEntrySheet?purged=true",
            html.select("#spamLogEntryPurging").attr("data-done-url"), html.html());
        assertTrue(html.select(".box.successmessage").isEmpty(), html.html());

        when(jobStatus.getState()).thenReturn(JobStatus.State.FINISHED);
        html = render();
        assertTrue(html.select("#spamLogEntryPurging").isEmpty(), html.html());
        assertEquals("The review has been saved, and the author of the spam has been deleted with their changes, their "
            + "profile history and their events.", html.select(".box.successmessage").text(), html.html());

        when(logTail.hasLogLevel(LogLevel.ERROR)).thenReturn(true);
        html = render();
        assertTrue(html.select(".box.successmessage").isEmpty(), html.html());
        assertEquals("The review has been saved, but the deletion of the author of the spam failed: see the logs.",
            html.select(".box.errormessage").text(), html.html());
    }

    @Test
    void confirmSpamOfAProtectedAuthor() throws Exception
    {
        allowEdit();
        DocumentReference spammerReference = mockSpammer();
        when(this.antiSpamScriptService.isProtectedUser(spammerReference, null)).thenReturn(true);

        Document html = confirmSpam(false);

        // Recorded at once, without deleting anything.
        verify(this.antiSpamScriptService, never()).purgeAuthors(any());
        assertTrue(html.text().contains("The author is protected, so nothing of theirs has been deleted."),
            html.text());
        assertEquals("spam", this.xwiki.getDocument(SHEET_REFERENCE, this.context)
            .getXObject(LOG_ENTRY_CLASS_REFERENCE).getStringValue(STATUS));
    }

    @Test
    void confirmSpamRequiresAdminRights() throws Exception
    {
        allowEdit();
        mockSpammer();
        when(this.oldcore.getMockRightService().hasAdminRights(any())).thenReturn(false);
        when(this.oldcore.getMockRightService().hasWikiAdminRights(any())).thenReturn(false);

        Document html = confirmSpam(true);

        verify(this.antiSpamScriptService, never()).purgeAuthors(any());
        assertTrue(html.text().contains("Only administrators can confirm this spam"), html.text());
        assertEquals("to_review", this.xwiki.getDocument(SHEET_REFERENCE, this.context)
            .getXObject(LOG_ENTRY_CLASS_REFERENCE).getStringValue(STATUS));
    }

    @Test
    void allowTheDomainOfAFalsePositive() throws Exception
    {
        allowEdit();
        XWikiDocument domains = new XWikiDocument(new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "AllowedDomains"));
        domains.setContent("# Allowed domains\ngithub.com\n");
        this.xwiki.saveDocument(domains, this.context);
        setEntryValues("reason", "profile_links", STATUS, "not_spam");
        setEntryValues("matches", "https://user@Company.Example:8080/about = [...link added to a user profile by an "
            + "untrusted user...]");

        Document html = render();

        assertEquals("company.example", html.select("#spamLogEntryActions input[name=allowDomain]").val());
        assertEquals("btn btn-default", html.select("#spamLogEntryActions input[type=submit]").attr("class"));
        assertEquals("btn btn-primary", html.select("#spamLogEntryReview input[name=review]").attr("class"));

        this.stubRequest.put("allowDomain", "company.example");
        this.stubRequest.put("form_token", "token");
        html = render();

        assertTrue(html.text().contains("The domain is allowed."), html.text());
        assertEquals("# Allowed domains\ngithub.com\ncompany.example\n",
            this.xwiki.getDocument(domains.getDocumentReference(), this.context).getContent());

    }

    @Test
    void allowNothingButADomainWithAValidToken() throws Exception
    {
        allowEdit();
        XWikiDocument domains = new XWikiDocument(new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "AllowedDomains"));
        domains.setContent("github.com");
        this.xwiki.saveDocument(domains, this.context);
        this.stubRequest.put("allowDomain", "evil.example/x");
        this.stubRequest.put("form_token", "token");

        assertTrue(render().text().contains("The domain cannot be allowed."));
        assertEquals("github.com", this.xwiki.getDocument(domains.getDocumentReference(), this.context).getContent());
    }

    @Test
    void allowADomainWithAnInvalidToken() throws Exception
    {
        allowEdit();
        this.stubRequest.put("allowDomain", "other.example");
        this.stubRequest.put("form_token", "invalid");

        assertTrue(render().text().contains("Nothing has been done since the request has expired."));
        assertTrue(this.xwiki.getDocument(new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "AllowedDomains"), this.context)
            .isNew());
    }

    @Test
    void editTheKeywordsOfAFalsePositive() throws Exception
    {
        allowEdit();
        setEntryValues(STATUS, "not_spam", "matches", "displayer runs = [...the displayer runs...]");

        Document html = render();

        assertEquals("Edit the spam keywords matching \"displayer runs\", e.g. to only match whole words or a longer "
            + "sentence.", html.select("#spamLogEntryActions li").text());
    }

    private DocumentReference mockSpammer() throws Exception
    {
        DocumentReference spammerReference = new DocumentReference("xwiki", "XWiki", "Spammer");
        this.xwiki.saveDocument(new XWikiDocument(spammerReference), this.context);
        setEntryValues("author", "xwiki:XWiki.Spammer", "document", "xwiki:Sandbox.Spam");
        DocumentReference spamReference = new DocumentReference("xwiki", "Sandbox", "Spam");
        // A page that someone else changed before the spammer is reverted, not deleted.
        DocumentReference revertedReference = new DocumentReference("xwiki", "Main", "Reverted");
        // A page that someone else changed after the spammer can't be cleaned automatically.
        DocumentReference sharedReference = new DocumentReference("xwiki", "Main", "Shared");
        when(this.antiSpamScriptService.getChanges(spammerReference, 500)).thenReturn(new AuthorChanges(
            Set.of(spamReference, revertedReference), Set.of(spamReference), Set.of(sharedReference), false));
        when(this.antiSpamScriptService.createEventQuery()).thenReturn(new SimpleEventQuery());
        when(this.antiSpamScriptService.countEvents(any())).thenReturn(2L);
        when(this.oldcore.getMockRightService().hasAdminRights(any())).thenReturn(true);
        when(this.oldcore.getMockRightService().hasWikiAdminRights(any())).thenReturn(true);
        return spammerReference;
    }

    private Document confirmSpam(boolean confirmed) throws Exception
    {
        this.stubRequest.put("review", "Save the review");
        this.stubRequest.put("form_token", "token");
        this.stubRequest.put(STATUS, "spam");
        this.stubRequest.put("note", "Spam " + SPECIAL_TEXT);
        if (confirmed) {
            this.stubRequest.put("confirmPurge", "Delete and confirm the spam");
        }
        return render();
    }

    private void setEntryValues(String... namesAndValues) throws Exception
    {
        XWikiDocument sheet = this.xwiki.getDocument(SHEET_REFERENCE, this.context);
        BaseObject entry = sheet.getXObject(LOG_ENTRY_CLASS_REFERENCE);
        for (int i = 0; i < namesAndValues.length; i += 2) {
            if ("matches".equals(namesAndValues[i])) {
                entry.setLargeStringValue(namesAndValues[i], namesAndValues[i + 1]);
            } else {
                entry.setStringValue(namesAndValues[i], namesAndValues[i + 1]);
            }
        }
        this.xwiki.saveDocument(sheet, this.context);
    }

    private void allowEdit() throws Exception
    {
        this.context.setUserReference(new DocumentReference("xwiki", "XWiki", "Admin"));
        // The reviewer can also view and edit the author and the allowed domains.
        when(this.oldcore.getMockRightService().hasAccessLevel(any(), any(), any(), any())).thenReturn(true);
        when(this.oldcore.getMockContextualAuthorizationManager().hasAccess(eq(Right.EDIT), any())).thenReturn(true);
        when(this.oldcore.getMockAuthorizationManager().hasAccess(eq(Right.EDIT), any(), any())).thenReturn(true);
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

    private Document render() throws Exception
    {
        // Render the sheet holding the entry, not the one in the XAR.
        XWikiDocument sheet = this.xwiki.getDocument(SHEET_REFERENCE, this.context);
        this.context.setDoc(sheet);
        return renderHTMLPage(sheet);
    }
}
