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
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.stream.Collectors;

import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.jsoup.select.Elements;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.xwiki.container.servlet.HttpServletRequestStub;
import org.xwiki.contrib.antispam.internal.SpamScanRequest;
import org.xwiki.contrib.antispam.script.AntiSpamScriptService;
import org.xwiki.csrf.script.CSRFTokenScriptService;
import org.xwiki.eventstream.Event;
import org.xwiki.eventstream.EventQuery;
import org.xwiki.eventstream.query.CompareQueryCondition;
import org.xwiki.eventstream.query.CompareQueryCondition.CompareType;
import org.xwiki.eventstream.query.InQueryCondition;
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
import com.xpn.xwiki.objects.BaseObject;
import com.xpn.xwiki.web.XWikiServletRequestStub;
import com.xpn.xwiki.web.XWikiServletResponseStub;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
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
    IncludeMacro.class,
    TestLiveDataMacro.class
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

    private static final DocumentReference KNOWN_USER_REFERENCE = new DocumentReference("xwiki", "XWiki", "Known");

    /**
     * All the filters of the recent changes, checked by default.
     */
    private static final String ALL_FILTERS =
        "onlyNotReviewed=on&filterKnownUsers=on&filterUserPages=on&filterPlaygrounds=on&filterAntispamPages=on";

    private static final String SPECIAL_NAME = "a]]{{info}}x{{/info}}<b>y</b>[[z";

    private static final String SPECIAL_VALUE = "\"/>{{/html}}{{info}}x{{/info}}<b>y</b>";

    @MockComponent
    private ExtendedRenderingConfiguration extendedRenderingConfiguration;

    @MockComponent
    private MacroCategoryManager macroCategoryManager;

    private static final DocumentReference HOME_LINKS_REFERENCE =
        new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "HomeLinks");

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
        // The tabs included by the home page.
        loadPage(new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "FindSpam"));
        loadPage(new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "UserChanges"));
    }

    @Test
    void passTheFiltersToTheRecentChanges() throws Exception
    {
        this.stubRequest.put("filtersSubmitted", "true");
        this.stubRequest.put("filterKnownUsers", "on");
        this.stubRequest.put("filterAntispamPages", "on");

        Document html = renderHTMLPage(WEB_HOME_REFERENCE);

        Elements table = html.select("#antispamReviewTabPane .test-livedata");
        assertEquals("antispamEvents", table.attr("data-source"));
        // Unchecking "Only not reviewed yet" lists all the changes.
        // The action marking a change as reviewed keeps the filters.
        assertEquals("filterKnownUsers=true&filterAntispamPages=true&reviewURL="
            + reviewURL("filterKnownUsers=on&filterAntispamPages=on"), table.attr("data-sourceparameters"));
        assertTrue(table.attr("data-content").contains("\"urlProperty\": \"reviewURL\""), html.html());
        assertEquals(List.of("filterKnownUsers", "filterAntispamPages"),
            html.select("#antispamEventFilters input[checked]").eachAttr("name"));
        // The form submitting the review and the selected events keeps the filters.
        assertEquals(List.of("filterKnownUsers", "filterAntispamPages"),
            html.select("#antispamEvents input[value=on]").eachAttr("name"));
    }

    @Test
    void deleteTheSelectedEvents() throws Exception
    {
        this.stubRequest.put("deleteEvents", "Delete Selected Events");
        // A parameter given twice has two values.
        this.stubRequest.put("event", "event1");
        this.stubRequest.put("event", "event2");
        this.stubRequest.put("filterUserPages", "on");
        this.stubRequest.put("form_token", "token");
        when(this.csrfScriptService.isTokenValid("token")).thenReturn(true);
        when(this.antiSpamScriptService.deleteEvent(any(String.class)))
            .thenReturn(CompletableFuture.completedFuture(Optional.empty()));
        XWikiServletResponseStub response = spy(this.response);
        this.context.setResponse(response);

        renderHTMLPage(WEB_HOME_REFERENCE);

        verify(this.antiSpamScriptService).deleteEvent("event1");
        verify(this.antiSpamScriptService).deleteEvent("event2");
        // The page is displayed again with the same filters, so that reloading it doesn't post the form again.
        verify(response).sendRedirect("/xwiki/bin/view/AntiSpam/?filtersSubmitted=true&filterUserPages=on");
    }

    @Test
    void deleteTheSelectedEventsWithInvalidToken() throws Exception
    {
        this.stubRequest.put("deleteEvents", "Delete Selected Events");
        this.stubRequest.put("event", "event1");
        this.stubRequest.put("form_token", "invalid");

        renderHTMLPage(WEB_HOME_REFERENCE);

        verify(this.antiSpamScriptService, never()).deleteEvent(any(String.class));
    }

    @Test
    void displayTheSearchForSpamWhileItRuns() throws Exception
    {
        JobStatus status = mock(JobStatus.class);
        when(status.getState()).thenReturn(JobStatus.State.RUNNING);
        SpamScanRequest request = new SpamScanRequest();
        request.setAllKeywords(true);
        when(status.getRequest()).thenReturn(request);
        when(this.antiSpamScriptService.getCurrentSearchJobStatus()).thenReturn(status);

        Document html = renderHTMLPage(WEB_HOME_REFERENCE);

        assertEquals(List.of("false", "true", "false"), html.select("[role=tab]").eachAttr("aria-selected"));
        assertEquals(1, html.select("#antispamKeywordsTabPane.active #antispamFindRunning").size(), html.html());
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
    void displayWhereTheFightAgainstSpamStands() throws Exception
    {
        when(this.antiSpamScriptService.countLogEntries(null, null, SpamLogEntry.Status.TO_REVIEW)).thenReturn(3L);
        when(this.antiSpamScriptService.countLogEntries(any(), eq(SpamLogEntry.Source.SAVE), isNull()))
            .thenReturn(7L);
        when(this.antiSpamScriptService.countLogEntries(any(), eq(SpamLogEntry.Source.SCAN), isNull()))
            .thenReturn(2L);
        // The spammers are deleted after 30 days when the configuration doesn't say otherwise.
        when(this.antiSpamScriptService.countDisabledSpammers(30)).thenReturn(1L);
        when(this.antiSpamScriptService.countEvents(any())).thenReturn(2L);

        Document html = renderHTMLPage(WEB_HOME_REFERENCE);
        // A view without any form sent doesn't check the CSRF token, which would log a warning.
        verify(this.csrfScriptService, never()).isTokenValid(any());
        // The spammers to delete are only counted: listing them checks the rights of each of them, which is too slow
        // for a page displayed on each visit when many spammers have been disabled.
        verify(this.antiSpamScriptService, never()).getDisabledSpammers(anyInt());

        // The search forms are included in their tabs.
        assertEquals(1, html.select("#antispamKeywordsTabPane form#antispamFindSpam").size(), html.html());
        assertEquals(1, html.select("#antispamUserTabPane form#antispamUserChanges").size(), html.html());
        assertTrue(html.select(".xwikirenderingerror").isEmpty(), html.html());
        assertEquals(List.of("Spam Log 3 to review", "Disabled Spam Users (0)", "Banned IP Addresses (0)",
            "Find Inactive Users"), html.select("#antispamResults li").eachText());
        // A scan can be started from the Scan page.
        assertEquals("Scan Recent Changes for Spam: off (scan now)",
            html.select("#antispamAutomation li").get(0).text());
        assertEquals(List.of("/xwiki/bin/view/AntiSpam/Code/ScanJob", "/xwiki/bin/view/AntiSpam/Code/Scan",
            "/xwiki/bin/view/AntiSpam/Code/ProfileScanJob", "/xwiki/bin/view/AntiSpam/Code/CleanupJob",
            "/xwiki/bin/view/AntiSpam/Code/Cleanup"),
            html.select("#antispamAutomation a").eachAttr("href"));
        assertEquals("Spam checking: off", html.select("#antispamStatus .antispam-pill-off").get(0).text());
        // The AntiSpam configuration doesn't exist, so spam checking is off.
        assertTrue(html.select("#antispamCheckingOff").text().contains("Spam checking is off"),
            html.html());
        assertTrue(html.select("#antispamToReview").text().startsWith("3 spam log entries"),
            html.html());
        assertTrue(html.select("#antispamSpammersToDelete").text().startsWith("1 user disabled as spammers for "
            + "more than 30 days"), html.html());
        assertTrue(html.select("#antispamNotReviewed").text().startsWith("2 changes not reviewed yet"),
            html.html());
        assertEquals("/xwiki/bin/view/AntiSpam/?findTab=review#antispamReviewTabPane",
            html.select("#antispamNotReviewed a").attr("href"));
        // The users to delete are listed by the Cleanup page.
        assertEquals("/xwiki/bin/view/AntiSpam/Code/Cleanup#antispamUsersToDelete",
            html.select("#antispamSpammersToDelete a").attr("href"));
        // The selected tab is exposed to assistive technologies.
        assertEquals(List.of("true", "false", "false"), html.select("[role=tab]").eachAttr("aria-selected"));
        assertEquals(Arrays.asList("7", "2", "3"),
            html.select("#antispamStatistics .antispam-card-value").eachText());
        // The counts include the previous 30 days, which are subtracted.
        assertEquals(Arrays.asList("0 during the previous 30 days", "0 during the previous 30 days"),
            html.select("#antispamStatistics .antispam-stat-trend").eachText());
        // All the filters are checked by default: the changes not reviewed yet, without the changes that rarely need
        // a review.
        assertEquals(List.of("onlyNotReviewed", "filterKnownUsers", "filterUserPages", "filterPlaygrounds",
            "filterAntispamPages"), html.select("#antispamEventFilters input[checked]").eachAttr("name"));
        assertTrue(html.select("#reviewState").text().contains("never been marked as reviewed"), html.html());
        assertEquals("filterKnownUsers=true&filterUserPages=true&filterPlaygrounds=true&filterAntispamPages=true"
            + "&reviewURL=" + reviewURL(ALL_FILTERS),
            html.select(".test-livedata").attr("data-sourceparameters"));
        // Nothing to mark as reviewed.
        assertTrue(html.select("#antispamMarkAllAsReviewed").isEmpty(), html.html());
    }

    @Test
    void displayNoCardWhenAllTheChangesAreReviewed() throws Exception
    {
        when(this.antiSpamScriptService.countEvents(any())).thenReturn(0L);

        Document html = renderHTMLPage(WEB_HOME_REFERENCE);

        assertTrue(html.select("#antispamNotReviewed").isEmpty(), html.html());
    }

    @Test
    void openWhatTheStatisticsCount() throws Exception
    {
        when(this.antiSpamScriptService.getKnownUserReferences()).thenReturn(List.of(KNOWN_USER_REFERENCE));

        Document html = renderHTMLPage(WEB_HOME_REFERENCE);

        // Each statistic opens the spam log entries it counts: their source during the last 30 days.
        List<String> statisticURLs = html.select("#antispamStatistics a").eachAttr("href");
        assertTrue(statisticURLs.get(0).matches("/xwiki/bin/view/AntiSpam/Code/SpamLog/\\?source=save&since=\\d+"),
            statisticURLs.get(0));
        assertTrue(statisticURLs.get(1).matches("/xwiki/bin/view/AntiSpam/Code/SpamLog/\\?source=scan&since=\\d+"),
            statisticURLs.get(1));
        // The changes counted as not reviewed are the ones the review tab lists by default, with all its filters
        // checked.
        ArgumentCaptor<EventQuery> countedQuery = ArgumentCaptor.forClass(EventQuery.class);
        verify(this.antiSpamScriptService).countEvents(countedQuery.capture());
        assertTrue(((SimpleEventQuery) countedQuery.getValue()).getConditions().containsAll(List.of(
            new CompareQueryCondition("space", "AntiSpam", CompareType.EQUALS, true),
            new CompareQueryCondition("space", "AntiSpam.", CompareType.STARTS_WITH, true),
            new CompareQueryCondition("space", "XWiki", CompareType.EQUALS, true),
            new CompareQueryCondition("wiki", "playground", CompareType.EQUALS, true),
            new CompareQueryCondition("wiki", "xclams", CompareType.EQUALS, true),
            new InQueryCondition(true, "user", List.of(KNOWN_USER_REFERENCE)),
            new CompareQueryCondition("user", "XWiki.superadmin", CompareType.ENDS_WITH, true))),
            countedQuery.getValue().toString());
    }

    @Test
    void displayTheLinksPanel() throws Exception
    {
        Document html = renderHTMLPage(WEB_HOME_REFERENCE);

        // The page holding the links doesn't exist: it is created from the template explaining what to write.
        assertTrue(html.select("#antispamLinks").isEmpty(), html.html());
        assertEquals("/xwiki/bin/edit/AntiSpam/Code/HomeLinks?editor=wiki&parent=AntiSpam.WebHome"
            + "&template=AntiSpam.Code.HomeLinksTemplate",
            html.select("#antispamConfiguration a:contains(Links panel)").attr("href"));

        // Only the explanation of the template: no link to display.
        XWikiDocument homeLinks = this.xwiki.getDocument(HOME_LINKS_REFERENCE, this.context);
        homeLinks.setContent("{{comment}}\nThe links of the panel.\n{{/comment}}\n");
        this.xwiki.saveDocument(homeLinks, this.context);

        html = renderHTMLPage(WEB_HOME_REFERENCE);

        assertTrue(html.select("#antispamLinks").isEmpty(), html.html());
        assertEquals("/xwiki/bin/view/AntiSpam/Code/HomeLinks",
            html.select("#antispamConfiguration a:contains(Links panel)").attr("href"));

        homeLinks = this.xwiki.getDocument(HOME_LINKS_REFERENCE, this.context);
        homeLinks.setContent(homeLinks.getContent() + "* [[Spam guide>>Main.SpamGuide]]\n");
        this.xwiki.saveDocument(homeLinks, this.context);

        html = renderHTMLPage(WEB_HOME_REFERENCE);

        // The panel includes the page holding the links.
        assertEquals(1, html.select("#antispamLinks").size(), html.html());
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
        DocumentReference documentReference = createDocument("Sandbox", "Page");
        List<Event> events = Arrays.asList(mockEvent("1", documentReference, documentReference));
        when(this.antiSpamScriptService.searchEvents(any())).thenReturn(events);
        this.xwiki.getUserClass(this.context);
        XWikiDocument adminProfile = new XWikiDocument(new DocumentReference("xwiki", "XWiki", "Admin"));
        BaseObject adminObject = adminProfile.newXObject(new LocalDocumentReference("XWiki", "XWikiUsers"),
            this.context);
        adminObject.setStringValue("first_name", "Ada");
        adminObject.setStringValue("last_name", "Lovelace");
        this.xwiki.saveDocument(adminProfile, this.context);
        this.stubRequest.put("reviewedUpTo", "1000");
        this.stubRequest.put("form_token", "token");
        this.stubRequest.put("onlyNotReviewed", "on");
        when(this.csrfScriptService.isTokenValid("token")).thenReturn(true);
        XWikiServletResponseStub response = spy(this.response);
        this.context.setResponse(response);

        renderHTMLPage(WEB_HOME_REFERENCE);

        // The page is displayed again without the review parameters, so that reloading it doesn't record the review
        // state again, e.g. after another admin marked more changes as reviewed.
        verify(response).sendRedirect("/xwiki/bin/view/AntiSpam/?filtersSubmitted=true&onlyNotReviewed=on");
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
        // The name of the reviewer, not their reference.
        assertEquals("Ada Lovelace", html.select("#reviewState a").text());
        // Only the changes made after the review are listed.
        assertEquals("reviewedUpTo=1000&filterKnownUsers=true&filterUserPages=true&filterPlaygrounds=true"
            + "&filterAntispamPages=true&reviewURL=" + reviewURL(ALL_FILTERS),
            html.select(".test-livedata").attr("data-sourceparameters"));
        // Marking all the changes as reviewed records the date of the last one.
        assertEquals("0", html.select("#antispamMarkAllAsReviewed").attr("value"));
        assertEquals("antispamEvents", html.select("#antispamMarkAllAsReviewed").attr("form"));
    }

    @Test
    void markAsReviewedWithInvalidToken() throws Exception
    {
        loadPage(REVIEW_STATE_CLASS_REFERENCE);
        this.stubRequest.put("reviewedUpTo", "1000");
        this.stubRequest.put("form_token", "invalid");
        XWikiServletResponseStub response = spy(this.response);
        this.context.setResponse(response);

        renderHTMLPage(WEB_HOME_REFERENCE);

        verify(response, never()).sendRedirect(any());
        assertTrue(this.xwiki.getDocument(REVIEW_STATE_REFERENCE, this.context).isNew());
    }

    /**
     * @return the URL marking a change as reviewed, with the given filters, encoded as a source parameter
     */
    private static String reviewURL(String filters)
    {
        return URLEncoder.encode("/xwiki/bin/view/AntiSpam/?form_token=token&filtersSubmitted=true&" + filters,
            StandardCharsets.UTF_8);
    }

    private void assertNoInterpretedMarkup(Document html)
    {
        assertTrue(html.select(".box.infomessage").isEmpty(), html.html());
        assertTrue(html.select("b").isEmpty(), html.html());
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
