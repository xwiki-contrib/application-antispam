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

import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.jsoup.select.Elements;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.container.servlet.HttpServletRequestStub;
import org.xwiki.contrib.antispam.script.AntiSpamScriptService;
import org.xwiki.csrf.script.CSRFTokenScriptService;
import org.xwiki.eventstream.Event;
import org.xwiki.eventstream.query.CompareQueryCondition;
import org.xwiki.eventstream.query.CompareQueryCondition.CompareType;
import org.xwiki.eventstream.query.SimpleEventQuery;
import org.xwiki.job.event.status.JobStatus;
import org.xwiki.job.script.JobScriptService;
import org.xwiki.logging.LogLevel;
import org.xwiki.logging.LogQueue;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.LocalDocumentReference;
import org.xwiki.model.reference.WikiReference;
import org.xwiki.model.script.ModelScriptService;
import org.xwiki.query.internal.ScriptQuery;
import org.xwiki.query.script.QueryManagerScriptService;
import org.xwiki.rendering.configuration.ExtendedRenderingConfiguration;
import org.xwiki.rendering.internal.macro.DefaultMacroIdFactory;
import org.xwiki.rendering.internal.macro.box.DefaultBoxMacro;
import org.xwiki.rendering.internal.macro.include.IncludeMacro;
import org.xwiki.rendering.internal.macro.message.ErrorMessageMacro;
import org.xwiki.rendering.internal.macro.message.InfoMessageMacro;
import org.xwiki.rendering.internal.syntax.SyntaxConverter;
import org.xwiki.rendering.internal.util.XWikiSyntaxEscaper;
import org.xwiki.rendering.macro.MacroCategoryManager;
import org.xwiki.rendering.script.RenderingScriptService;
import org.xwiki.script.service.ScriptService;
import org.xwiki.security.authorization.Right;
import org.xwiki.security.script.SecurityScriptServiceComponentList;
import org.xwiki.test.annotation.ComponentList;
import org.xwiki.test.junit5.mockito.MockComponent;
import org.xwiki.test.page.HTML50ComponentList;
import org.xwiki.test.page.PageTest;
import org.xwiki.test.page.XWikiSyntax21ComponentList;
import org.xwiki.user.internal.document.CurrentUserReferenceResolver;

import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.web.XWikiServletRequestStub;
import com.xpn.xwiki.web.XWikiServletResponseStub;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Page test for the document {@code AntiSpam.WebHome}.
 *
 * @version $Id$
 */
@ComponentList({
    RenderingScriptService.class,
    DefaultMacroIdFactory.class,
    XWikiSyntaxEscaper.class,
    SyntaxConverter.class,
    InfoMessageMacro.class,
    ErrorMessageMacro.class,
    CurrentUserReferenceResolver.class,
    ModelScriptService.class,
    DefaultBoxMacro.class,
    IncludeMacro.class
})
@HTML50ComponentList
@XWikiSyntax21ComponentList
@SecurityScriptServiceComponentList
class WebHomePageTest extends PageTest
{
    private static final DocumentReference WEB_HOME_REFERENCE = new DocumentReference("xwiki", "AntiSpam", "WebHome");

    private static final DocumentReference REVIEW_STATE_REFERENCE =
        new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "ReviewState");

    private static final DocumentReference REVIEW_STATE_CLASS_REFERENCE =
        new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "ReviewStateClass");

    private static final String SPECIAL_NAME = "a]]{{info}}x{{/info}}<b>y</b>[[z";

    private static final String SPECIAL_VALUE = "\"/>{{/html}}{{info}}x{{/info}}<b>y</b>";

    @MockComponent
    private ExtendedRenderingConfiguration extendedRenderingConfiguration;

    @MockComponent
    private MacroCategoryManager macroCategoryManager;

    private AntiSpamScriptService antiSpamScriptService;

    private CSRFTokenScriptService csrfScriptService;

    private QueryManagerScriptService queryScriptService;

    private JobScriptService jobScriptService;

    @BeforeEach
    void setUp() throws Exception
    {
        this.antiSpamScriptService = mock(AntiSpamScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "antispam", this.antiSpamScriptService);
        when(this.antiSpamScriptService.createEventQuery()).thenReturn(new SimpleEventQuery());

        this.csrfScriptService = mock(CSRFTokenScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "csrf", this.csrfScriptService);
        when(this.csrfScriptService.getToken()).thenReturn("token");

        this.queryScriptService = this.componentManager.registerMockComponent(ScriptService.class, "query",
            QueryManagerScriptService.class, false);
        this.jobScriptService =
            this.componentManager.registerMockComponent(ScriptService.class, "job", JobScriptService.class, false);

        loadPage(WEB_HOME_REFERENCE);
    }

    @Test
    void displayLatestChangesWithSpecialCharactersInReferences() throws Exception
    {
        DocumentReference existingUserReference = createDocument("XWiki", SPECIAL_NAME + " user");
        DocumentReference missingUserReference = new DocumentReference("xwiki", "XWiki", SPECIAL_NAME + " missing");
        DocumentReference existingDocumentReference = createDocument("Sandbox", SPECIAL_NAME + " page");
        DocumentReference missingDocumentReference = new DocumentReference("xwiki", "Sandbox", SPECIAL_NAME + " gone");

        List<Event> events = Arrays.asList(
            mockEvent("1", existingDocumentReference, existingUserReference),
            mockEvent("2", missingDocumentReference, missingUserReference));
        when(this.antiSpamScriptService.searchEvents(any())).thenReturn(events);

        Document html = renderHTMLPage(WEB_HOME_REFERENCE);

        assertNoInterpretedMarkup(html);
        String text = html.select("#events").text();
        assertTrue(text.contains(existingDocumentReference + " (v1.1)"), text);
        assertTrue(text.contains(missingDocumentReference + " (v1.1)"), text);
        assertTrue(text.contains(existingUserReference.toString()), text);
        assertTrue(text.contains(missingUserReference.toString()), text);
        Set<String> linkTexts = html.select("#events a").stream().map(Element::text).collect(Collectors.toSet());
        assertTrue(linkTexts.contains(existingDocumentReference + " (v1.1)"), linkTexts.toString());
        assertTrue(linkTexts.contains(existingUserReference.toString()), linkTexts.toString());
    }

    @Test
    void hideTheChangesOfTheAntiSpamPages() throws Exception
    {
        SimpleEventQuery query = new SimpleEventQuery();
        when(this.antiSpamScriptService.createEventQuery()).thenReturn(query);
        this.stubRequest.put("filterAntispamPages", "on");

        renderHTMLPage(WEB_HOME_REFERENCE);

        // All the spaces of the application are hidden, e.g. AntiSpam.Code where the checks update the lists.
        assertTrue(query.getConditions().contains(new CompareQueryCondition("space", "AntiSpam", CompareType.EQUALS,
            true)), query.getConditions().toString());
        assertTrue(query.getConditions().contains(new CompareQueryCondition("space", "AntiSpam.",
            CompareType.STARTS_WITH, true)), query.getConditions().toString());
    }

    @Test
    void displayThePagesLeftByTheUpgrade() throws Exception
    {
        loginAsAdmin();
        leavePages("AntiSpamSheet", "IPAddresses", SPECIAL_NAME);
        DocumentReference newIPAddresses = new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "IPAddresses");
        this.xwiki.saveDocument(new XWikiDocument(newIPAddresses), this.context);
        LogQueue log = new LogQueue();
        log.addLogEvent(LogLevel.WARN, "[{}] was edited since the application was installed",
            new Object[] { "xwiki:AntiSpam.Code.IPAddresses" });
        finishMigration(log, null);

        Document html = renderHTMLPage(WEB_HOME_REFERENCE);

        assertNoInterpretedMarkup(html);
        // The message is an HTML block of its own, like the status above it.
        assertTrue(html.select(".xwikirenderingerror").isEmpty(), html.html());
        assertEquals("Spam checking: off", html.select("#antispamStatus .antispam-pill-off").get(0).text());
        Elements pages = html.select("#antispamCodeSpaceMigrationPages li");
        assertEquals(3, pages.size(), html.html());
        assertEquals("AntiSpam.AntiSpamSheet", pages.get(0).select(".antispam-left-page").text());
        // A page of the application that the new version doesn't ship has no new page.
        assertTrue(pages.get(0).select(".antispam-new-page").isEmpty(), pages.outerHtml());
        assertEquals("AntiSpam.Code.IPAddresses", pages.get(1).select(".antispam-new-page").text());
        assertEquals("/xwiki/bin/view/AntiSpam/Code/IPAddresses",
            pages.get(1).select(".antispam-new-page").attr("href"));
        assertTrue(html.select("#antispamCodeSpaceMigration").text()
            .contains("antispam.home.codeSpaceMigration.action"), html.html());
        assertTrue(html.select("#antispamCodeSpaceMigrationFailed").isEmpty(), html.html());
        assertTrue(html.select("#antispamCodeSpaceMigrationLog").isEmpty(), html.html());
        assertEquals("/xwiki/bin/view/AntiSpam/?showMigrationLog=true",
            html.select("#antispamCodeSpaceMigrationShowLog").attr("href"));

        this.stubRequest.put("showMigrationLog", "true");
        html = renderHTMLPage(WEB_HOME_REFERENCE);

        Elements logItems = html.select("#antispamCodeSpaceMigrationLog li");
        assertEquals(1, logItems.size(), html.html());
        assertEquals("[xwiki:AntiSpam.Code.IPAddresses] was edited since the application was installed",
            logItems.text());
        assertTrue(logItems.hasClass("log-item-warn"), logItems.outerHtml());
    }

    @Test
    void displayTheFailureOfTheMigration() throws Exception
    {
        loginAsAdmin();
        leavePages("Keywords");
        finishMigration(new LogQueue(), new RuntimeException("error"));

        Document html = renderHTMLPage(WEB_HOME_REFERENCE);

        assertEquals("antispam.home.codeSpaceMigration.failed",
            html.select("#antispamCodeSpaceMigrationFailed").text());
        assertEquals("AntiSpam.Keywords", html.select("#antispamCodeSpaceMigrationPages li").text());
        assertFalse(html.select("#antispamCodeSpaceMigrationShowLog").isEmpty(), html.html());

        // Once the administrator has handled the pages left, the failure no longer matters.
        leavePages();
        html = renderHTMLPage(WEB_HOME_REFERENCE);

        assertTrue(html.select("#antispamCodeSpaceMigration").isEmpty(), html.html());
    }

    @Test
    void displayNothingAboutTheMigrationWhenItLeftNothing() throws Exception
    {
        loginAsAdmin();
        leavePages();
        finishMigration(new LogQueue(), null);

        Document html = renderHTMLPage(WEB_HOME_REFERENCE);

        assertTrue(html.select("#antispamCodeSpaceMigration").isEmpty(), html.html());
    }

    @Test
    void displayNothingAboutTheMigrationToTheUsersWhoArentAdmin() throws Exception
    {
        this.context.setUserReference(new DocumentReference("xwiki", "XWiki", "Editor"));
        leavePages("AntiSpamSheet");

        Document html = renderHTMLPage(WEB_HOME_REFERENCE);

        assertTrue(html.select("#antispamCodeSpaceMigration").isEmpty(), html.html());
    }

    @Test
    void displayTheBadgesOfTheAuthors() throws Exception
    {
        this.xwiki.getUserClass(this.context);
        DocumentReference disabledUserReference = createUser("Disabled", 0);
        DocumentReference newUserReference = createUser("NewUser", 1);
        DocumentReference trustedUserReference = createUser("Trusted", 1);
        when(this.antiSpamScriptService.isTrustedUser(trustedUserReference)).thenReturn(true);
        DocumentReference documentReference = createDocument("Sandbox", "Page");
        List<Event> events = Arrays.asList(mockEvent("1", documentReference, disabledUserReference),
            mockEvent("2", documentReference, newUserReference), mockEvent("3", documentReference, newUserReference),
            mockEvent("4", documentReference, trustedUserReference));
        when(this.antiSpamScriptService.searchEvents(any())).thenReturn(events);

        Document html = renderHTMLPage(WEB_HOME_REFERENCE);

        assertEquals(Arrays.asList("Disabled", "Untrusted", "Untrusted", ""),
            html.select("#events tbody tr").stream().map(row -> row.select(".antispam-badge").text()).toList());
        // The trust of a user is checked once.
        verify(this.antiSpamScriptService).isTrustedUser(newUserReference);
    }

    @Test
    void displaySearchResultsWithSpecialCharactersInReferences() throws Exception
    {
        this.stubRequest.put("query", "term");
        this.stubRequest.put("form_token", "token");
        when(this.csrfScriptService.isTokenValid("token")).thenReturn(true);

        DocumentReference authorReference = createDocument("XWiki", SPECIAL_NAME + " user");
        DocumentReference documentReference = createDocument("Sandbox", SPECIAL_NAME + " page");
        DocumentReference protectedDocumentReference = createDocument("Sandbox", SPECIAL_NAME + " protected");
        when(this.antiSpamScriptService.getMatchingDocuments("\"term\"", 500, 0)).thenReturn(Arrays.asList(
            new MatchingReference(documentReference, authorReference),
            new MatchingReference(protectedDocumentReference, authorReference)));
        when(this.antiSpamScriptService.getLastAuthorReferences(any()))
            .thenReturn(Collections.singleton(authorReference));
        when(this.antiSpamScriptService.isProtectedUser(authorReference, protectedDocumentReference))
            .thenReturn(true);
        DocumentReference sharedDocumentReference = createDocument("Sandbox", SPECIAL_NAME + " shared");
        when(this.antiSpamScriptService.getChanges(authorReference, 500))
            .thenReturn(new AuthorChanges(Set.of(), Set.of(sharedDocumentReference)));

        Document html = renderHTMLPage(WEB_HOME_REFERENCE);

        assertNoInterpretedMarkup(html);
        // The pages someone else changed after the author are listed, to clean them by hand.
        assertEquals(sharedDocumentReference.toString(), html.select("#antispamCleanByHand + p + ul a").text());
        Set<String> linkTexts = html.select("a").stream().map(Element::text).collect(Collectors.toSet());
        assertTrue(linkTexts.contains(documentReference.toString()), linkTexts.toString());
        assertTrue(linkTexts.contains(protectedDocumentReference.toString()), linkTexts.toString());
        assertTrue(linkTexts.contains(authorReference.toString()), linkTexts.toString());
        String errorText = html.select(".box.errormessage").text();
        assertTrue(errorText.contains("This change was made by [" + authorReference + "]"), errorText);
    }

    @Test
    void displayWhereTheFightAgainstSpamStands() throws Exception
    {
        when(this.antiSpamScriptService.countLogEntries(null, null, SpamLogEntry.Status.TO_REVIEW)).thenReturn(3L);
        when(this.antiSpamScriptService.countLogEntries(any(), eq(SpamLogEntry.Source.SAVE), isNull()))
            .thenReturn(7L);
        when(this.antiSpamScriptService.countLogEntries(any(), eq(SpamLogEntry.Source.SCAN), isNull()))
            .thenReturn(2L);
        // The spammers are deleted after 30 days when the configuration doesn't say otherwise.
        when(this.antiSpamScriptService.getDisabledSpammers(30))
            .thenReturn(Arrays.asList(new DocumentReference("xwiki", "XWiki", "Spammer")));

        loadPage(new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "Scan"));

        Document html = renderHTMLPage(WEB_HOME_REFERENCE);
        // A view without any form sent doesn't check the CSRF token, which would log a warning.
        verify(this.csrfScriptService, never()).isTokenValid(any());

        // The scan form is included in its tab.
        assertEquals(1, html.select("#antispamScanPane form#scan").size(), html.html());

        // The only rendering error is the one of the template macro, which isn't available in page tests.
        assertEquals(List.of("Unknown macro: template. Click on this message for details."),
            html.select(".xwikirenderingerror").eachText(), html.html());
        assertEquals(List.of("Spam Log 3 to review", "Disabled Spam Users (0)", "Banned IP Addresses (0)",
            "Find Inactive Users"), html.select("#antispamResults li").eachText());
        assertEquals("Scan Recent Changes for Spam: off", html.select("#antispamAutomation li").get(0).text());
        assertEquals(List.of("/xwiki/bin/view/AntiSpam/Code/ScanJob", "/xwiki/bin/view/AntiSpam/Code/ProfileScanJob",
            "/xwiki/bin/view/AntiSpam/Code/CleanupJob", "/xwiki/bin/view/AntiSpam/Code/Cleanup"),
            html.select("#antispamAutomation a").eachAttr("href"));
        assertEquals("Spam checking: off", html.select("#antispamStatus .antispam-pill-off").get(0).text());
        // The AntiSpam configuration doesn't exist, so spam checking is off.
        assertTrue(html.select("#antispamCheckingOff").text().contains("Spam checking is off"),
            html.html());
        assertTrue(html.select("#antispamToReview").text().startsWith("3 spam log entries"),
            html.html());
        assertTrue(html.select("#antispamSpammersToDelete").text().startsWith("1 user disabled as spammers for "
            + "more than 30 days"), html.html());
        // The users to delete are listed by the Cleanup page.
        assertEquals("/xwiki/bin/view/AntiSpam/Code/Cleanup#antispamUsersToDelete",
            html.select("#antispamSpammersToDelete a").attr("href"));
        // The selected tab is exposed to assistive technologies.
        assertEquals(List.of("true", "false"), html.select("[role=tab]").eachAttr("aria-selected"));
        assertEquals(Arrays.asList("7", "2", "3"),
            html.select("#antispamStatistics .antispam-card-value").eachText());
        // The counts include the previous 30 days, which are subtracted.
        assertEquals(Arrays.asList("0 during the previous 30 days", "0 during the previous 30 days"),
            html.select("#antispamStatistics .antispam-stat-trend").eachText());
        // The changes not reviewed yet are displayed by default.
        assertTrue(html.select("#onlyNotReviewed").hasAttr("checked"), html.html());
        assertTrue(html.select("#reviewState").text().contains("never been marked as reviewed"), html.html());
    }

    @Test
    void markAsReviewed() throws Exception
    {
        loadPage(REVIEW_STATE_CLASS_REFERENCE);
        this.context.setUserReference(new DocumentReference("xwiki", "XWiki", "Admin"));
        for (String right : Arrays.asList("view", "edit")) {
            when(this.oldcore.getMockRightService().hasAccessLevel(eq(right), any(),
                eq("xwiki:AntiSpam.Code.ReviewState"), any())).thenReturn(true);
        }
        when(this.oldcore.getMockContextualAuthorizationManager().hasAccess(Right.EDIT, REVIEW_STATE_REFERENCE))
            .thenReturn(true);
        when(this.oldcore.getMockAuthorizationManager().hasAccess(eq(Right.EDIT), any(), eq(REVIEW_STATE_REFERENCE)))
            .thenReturn(true);
        SimpleEventQuery query = new SimpleEventQuery();
        when(this.antiSpamScriptService.createEventQuery()).thenReturn(query);
        DocumentReference documentReference = createDocument("Sandbox", "Page");
        List<Event> events = Arrays.asList(mockEvent("1", documentReference, documentReference));
        when(this.antiSpamScriptService.searchEvents(any())).thenReturn(events);
        this.stubRequest.put("reviewedUpTo", "1000");
        this.stubRequest.put("form_token", "token");
        this.stubRequest.put("onlyNotReviewed", "on");
        when(this.csrfScriptService.isTokenValid("token")).thenReturn(true);
        XWikiServletResponseStub response = spy(this.response);
        this.context.setResponse(response);

        renderHTMLPage(WEB_HOME_REFERENCE);

        // The page is displayed again without the review parameters, so that reloading it doesn't record the review
        // state again, e.g. after another admin marked more changes as reviewed.
        verify(response).sendRedirect("/xwiki/bin/view/AntiSpam/?onlyNotReviewed=on");
        this.stubRequest = new HttpServletRequestStub();
        this.stubRequest.put("onlyNotReviewed", "on");
        this.context.setRequest(new XWikiServletRequestStub(this.stubRequest));
        this.context.setResponse(this.response);
        this.context.setFinished(false);
        Document html = renderHTMLPage(WEB_HOME_REFERENCE);

        assertTrue(html.select(".xwikirenderingerror").isEmpty(), html.html());
        XWikiDocument reviewState = this.xwiki.getDocument(REVIEW_STATE_REFERENCE, this.context);
        assertEquals(new Date(1000), reviewState.getXObject(REVIEW_STATE_CLASS_REFERENCE).getDateValue("reviewedUpTo"));
        assertEquals("xwiki:XWiki.Admin",
            reviewState.getXObject(REVIEW_STATE_CLASS_REFERENCE).getStringValue("reviewer"));
        assertTrue(reviewState.isHidden());
        assertTrue(html.select("#reviewState").text().startsWith("Reviewed up to"), html.html());
        // Only the changes made after the review are listed, each of them allowing to mark it as the last reviewed.
        assertTrue(query.getConditions().toString().contains("date"), query.getConditions().toString());
        Elements reviewButtons = html.select("#events button[name=reviewedUpTo][title]");
        assertEquals("0", reviewButtons.attr("value"));
        // The button looks like the row actions of the Live Data tables.
        assertEquals("Reviewed up to here", reviewButtons.select(".antispam-row-action-name").text());
        assertTrue(reviewButtons.hasClass("antispam-row-action"), reviewButtons.outerHtml());
    }

    @Test
    void displaySearchFormWithSpecialCharactersInRequestParameters() throws Exception
    {
        this.stubRequest.put("query", SPECIAL_VALUE);
        this.stubRequest.put("user", SPECIAL_VALUE);

        Document html = renderHTMLPage(WEB_HOME_REFERENCE);

        assertNoInterpretedMarkup(html);
        assertEquals(SPECIAL_VALUE, html.select("#search input[name=query]").attr("value"));
        assertEquals(SPECIAL_VALUE, html.select("#search input[name=user]").attr("value"));
    }

    private void assertNoInterpretedMarkup(Document html)
    {
        assertTrue(html.select(".box.infomessage").isEmpty(), html.html());
        assertTrue(html.select("b").isEmpty(), html.html());
    }

    @Test
    void listThePagesToCleanByHandOnce() throws Exception
    {
        this.stubRequest.put("query", "term");
        this.stubRequest.put("form_token", "token");
        when(this.csrfScriptService.isTokenValid("token")).thenReturn(true);
        DocumentReference firstAuthorReference = createDocument("XWiki", "First");
        DocumentReference secondAuthorReference = createDocument("XWiki", "Second");
        when(this.antiSpamScriptService.getLastAuthorReferences(any()))
            .thenReturn(Set.of(firstAuthorReference, secondAuthorReference));
        // Both spammers changed the same page, then someone else did.
        DocumentReference sharedDocumentReference = createDocument("Sandbox", "Shared");
        AuthorChanges changes = new AuthorChanges(Set.of(), Set.of(sharedDocumentReference));
        when(this.antiSpamScriptService.getChanges(firstAuthorReference, 500)).thenReturn(changes);
        when(this.antiSpamScriptService.getChanges(secondAuthorReference, 500)).thenReturn(changes);

        Document html = renderHTMLPage(WEB_HOME_REFERENCE);

        assertEquals(List.of(sharedDocumentReference.toString()),
            html.select("#antispamCleanByHand + p + ul a").eachText(), html.html());
    }

    private DocumentReference createDocument(String space, String name) throws Exception
    {
        DocumentReference reference = new DocumentReference("xwiki", space, name);
        this.xwiki.saveDocument(new XWikiDocument(reference), this.context);
        return reference;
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

    private Event mockEvent(String id, DocumentReference documentReference, DocumentReference userReference)
    {
        Event event = mock(Event.class);
        when(event.getId()).thenReturn(id);
        when(event.getDocument()).thenReturn(documentReference);
        when(event.getDocumentVersion()).thenReturn("1.1");
        when(event.getUser()).thenReturn(userReference);
        when(event.getDate()).thenReturn(new Date(0));
        when(event.getType()).thenReturn("update");
        return event;
    }
    private void loginAsAdmin()
    {
        DocumentReference adminReference = new DocumentReference("xwiki", "XWiki", "Admin");
        this.context.setUserReference(adminReference);
        when(this.oldcore.getMockAuthorizationManager().hasAccess(Right.ADMIN, adminReference,
            new WikiReference("xwiki"))).thenReturn(true);
    }

    private void leavePages(String... pageNames) throws Exception
    {
        ScriptQuery query = mock(ScriptQuery.class);
        when(this.queryScriptService.xwql(contains("doc.space = 'AntiSpam'"))).thenReturn(query);
        when(query.execute()).thenReturn(List.of(pageNames));
    }

    private void finishMigration(LogQueue log, Throwable error)
    {
        JobStatus status = mock(JobStatus.class);
        when(status.getLogTail()).thenReturn(log);
        when(status.getError()).thenReturn(error);
        when(this.jobScriptService.getJobStatus(List.of("antispam", "codeSpaceMigration"))).thenReturn(status);
    }
}
