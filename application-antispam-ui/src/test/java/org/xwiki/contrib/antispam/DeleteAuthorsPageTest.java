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
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.jsoup.nodes.Document;
import org.jsoup.select.Elements;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.container.servlet.HttpServletResponseStub;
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
import org.xwiki.model.reference.LocalDocumentReference;
import org.xwiki.model.script.ModelScriptService;
import org.xwiki.rendering.internal.macro.include.IncludeMacro;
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
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Page test for the document {@code AntiSpam.Code.DeleteAuthors}.
 *
 * @version $Id$
 */
@ComponentList({
    CurrentUserReferenceResolver.class,
    ModelScriptService.class,
    IncludeMacro.class,
    TestLiveDataMacro.class
})
@HTML50ComponentList
@XWikiSyntax21ComponentList
class DeleteAuthorsPageTest extends PageTest
{
    private static final DocumentReference DELETE_AUTHORS_REFERENCE =
        new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "DeleteAuthors");

    private static final String SPECIAL_NAME = "a\"/><b>y</b>{{/html}}";

    private static final DocumentReference SPAMMER = new DocumentReference("xwiki", "XWiki", "Spammer");

    private static final DocumentReference OTHER_SPAMMER = new DocumentReference("xwiki", "XWiki", "Other");

    private static final DocumentReference ADMIN = new DocumentReference("xwiki", "XWiki", "Admin");

    private AntiSpamScriptService antiSpamScriptService;

    private CSRFTokenScriptService csrfScriptService;

    @BeforeEach
    void setUp() throws Exception
    {
        this.antiSpamScriptService = mock(AntiSpamScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "antispam", this.antiSpamScriptService);
        when(this.antiSpamScriptService.getChanges(any(), any(Integer.class)))
            .thenReturn(new AuthorChanges(Set.of(), Set.of()));
        when(this.antiSpamScriptService.isProtectedUser(ADMIN, DELETE_AUTHORS_REFERENCE)).thenReturn(true);

        this.csrfScriptService = mock(CSRFTokenScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "csrf", this.csrfScriptService);
        when(this.csrfScriptService.getToken()).thenReturn("token");
        when(this.csrfScriptService.isTokenValid("token")).thenReturn(true);

        loadPage(new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "AuthorDeletionMacros"));
        loadPage(DELETE_AUTHORS_REFERENCE);
    }

    @Test
    void listWhatWillBeDeleted() throws Exception
    {
        DocumentReference spamPage = createDocument("Sandbox", SPECIAL_NAME + " spam");
        DocumentReference revertedPage = createDocument("Sandbox", SPECIAL_NAME + " reverted");
        DocumentReference sharedPage = createDocument("Sandbox", SPECIAL_NAME + " shared");
        // They changed more pages than listed.
        when(this.antiSpamScriptService.getChanges(SPAMMER, 500)).thenReturn(
            new AuthorChanges(Set.of(spamPage, revertedPage), Set.of(spamPage), Set.of(sharedPage), true));
        XWikiDocument profile = new XWikiDocument(SPAMMER);
        profile.newXObject(new LocalDocumentReference("XWiki", "XWikiUsers"), this.context);
        this.xwiki.saveDocument(profile, this.context);
        // The events of each author, deleted with them.
        SimpleEventQuery query = mock(SimpleEventQuery.class);
        when(this.antiSpamScriptService.createEventQuery()).thenReturn(query);
        mockEventCount(query, "xwiki:XWiki.Spammer", 3);
        mockEventCount(query, "xwiki:XWiki.Other", 1);
        submit("xwiki:XWiki.Spammer", "XWiki.Admin", "XWiki.Other", "XWiki.Clean");

        Document html = renderHTMLPage(DELETE_AUTHORS_REFERENCE);

        assertTrue(html.select("b").isEmpty(), html.html());
        // The protected users are never deleted.
        assertEquals("xwiki:XWiki.Admin", html.select("#antispamProtectedAuthors li").text());
        Elements authors = html.select(".antispam-author-to-delete");
        assertEquals(List.of("xwiki:XWiki.Spammer", "xwiki:XWiki.Other", "xwiki:XWiki.Clean"),
            authors.select("h2").eachText());
        // For each author, the categories of what is deleted that aren't empty.
        assertEquals(List.of("User profile", "Pages deleted (1)", "Pages reverted (1)",
            "Pages kept, to clean by hand (1)", "Events (3)"), authors.get(0).select("h3").eachText());
        assertEquals(List.of("User profile", "Events (1)"), authors.get(1).select("h3").eachText());
        assertTrue(authors.get(0).select(".antispam-deleted-user").text().startsWith("Deleted for good, with its "
            + "history"), authors.get(0).html());
        assertEquals("The profile doesn't exist anymore.", authors.get(1).select(".antispam-deleted-user").text());
        assertEquals(spamPage.toString(), html.select(".antispam-deleted-pages a").text());
        assertEquals(revertedPage.toString(), html.select(".antispam-reverted-pages a").text());
        // The pages changed by someone else afterwards are cleaned by hand, from their history.
        assertEquals(sharedPage.toString(), html.select(".antispam-pages-to-clean-by-hand a").text());
        assertTrue(html.select(".antispam-pages-to-clean-by-hand a").attr("href").endsWith("?viewer=history"));
        // Only the first author changed more pages than listed.
        assertEquals(1, html.select(".antispam-limit-reached").size(), html.html());
        assertEquals(1, authors.get(0).select(".antispam-limit-reached").size(), html.html());
        // The events of each author who has some, after their categories.
        assertEquals(List.of("antispamAuthorEvents1", "antispamAuthorEvents2"),
            html.select(".test-livedata").eachAttr("data-id"));
        assertEquals(List.of("user=xwiki%3AXWiki.Spammer", "user=xwiki%3AXWiki.Other"),
            html.select(".test-livedata").eachAttr("data-sourceparameters"));
        assertEquals("No event in the activity stream.", authors.get(2).select(".noitems").text());
        // The authors are deleted one after the other, which what is listed for each of them ignores.
        assertTrue(html.select("#antispamSeveralAuthors").text().startsWith("The changes of each author are listed as "
            + "if they were deleted alone."), html.html());
        assertEquals(List.of("xwiki:XWiki.Spammer", "xwiki:XWiki.Other", "xwiki:XWiki.Clean"),
            html.select("#antispamDeleteAuthors input[name=author]").eachAttr("value"));
        assertEquals("keywords", html.select("#antispamDeleteAuthors input[name=source]").attr("value"));
        verify(this.antiSpamScriptService, never()).purgeAuthors(any(), anyMap());
    }

    @Test
    void deleteTheAuthorsFoundByASearch() throws Exception
    {
        submit("xwiki:XWiki.Spammer", "xwiki:XWiki.Other", "XWiki.Admin");
        this.stubRequest.put("confirm", "Delete");
        DocumentReference page = new DocumentReference("xwiki", "Sandbox", "Page");
        when(this.antiSpamScriptService.getKeywordMatches()).thenReturn(List.of(
            new KeywordMatch(page, SPAMMER, Map.of("casino", "best casino")),
            new KeywordMatch(page, ADMIN, Map.of("casino", "casino"))));
        when(this.antiSpamScriptService.purgeAuthors(any(), anyMap())).thenReturn(mock(Job.class));
        List<String> redirects = recordRedirects();

        renderHTMLPage(DELETE_AUTHORS_REFERENCE);

        // Each deleted author is logged, with the content found by the search.
        verify(this.antiSpamScriptService).purgeAuthors(List.of(SPAMMER, OTHER_SPAMMER),
            Map.of(SPAMMER, Map.of("casino", "best casino"), OTHER_SPAMMER, Map.of()));
        assertEquals(List.of("/xwiki/bin/view/AntiSpam/Code/DeleteAuthors?purging=true"), redirects);
    }

    @Test
    void deleteWhileOtherAuthorsAreBeingDeleted() throws Exception
    {
        submit("xwiki:XWiki.Spammer");
        this.stubRequest.put("confirm", "Delete");
        JobStatus jobStatus = mock(JobStatus.class);
        when(jobStatus.getState()).thenReturn(JobStatus.State.RUNNING);
        when(jobStatus.getLogTail()).thenReturn(new LogQueue());
        when(this.antiSpamScriptService.getCurrentPurgeJobStatus()).thenReturn(jobStatus);
        List<String> redirects = recordRedirects();

        Document html = renderHTMLPage(DELETE_AUTHORS_REFERENCE);

        // Only one deletion runs at a time: the user is told that the authors confirmed haven't been deleted.
        verify(this.antiSpamScriptService, never()).purgeAuthors(any(), anyMap());
        assertTrue(redirects.isEmpty());
        assertTrue(html.select("#antispamDeletionRefused").text().startsWith("Other authors are being deleted, so the "
            + "ones you confirmed haven't been"), html.html());
        assertEquals(1, html.select("#antispamDeleting").size(), html.html());
    }

    @Test
    void deleteWhenAnotherDeletionStartsMeanwhile() throws Exception
    {
        submit("xwiki:XWiki.Spammer");
        this.stubRequest.put("confirm", "Delete");
        JobStatus jobStatus = mock(JobStatus.class);
        when(jobStatus.getState()).thenReturn(JobStatus.State.RUNNING);
        when(jobStatus.getLogTail()).thenReturn(new LogQueue());
        // Another deletion is started between the check and the start of this one.
        when(this.antiSpamScriptService.getCurrentPurgeJobStatus()).thenReturn(null, jobStatus);
        when(this.antiSpamScriptService.purgeAuthors(any(), anyMap())).thenReturn(null);
        List<String> redirects = recordRedirects();

        Document html = renderHTMLPage(DELETE_AUTHORS_REFERENCE);

        assertTrue(redirects.isEmpty());
        assertEquals(1, html.select("#antispamDeletionRefused").size(), html.html());
        assertEquals(1, html.select("#antispamDeleting").size(), html.html());
    }

    @Test
    void deleteWithInvalidToken() throws Exception
    {
        submit("xwiki:XWiki.Spammer");
        this.stubRequest.put("confirm", "Delete");
        when(this.csrfScriptService.isTokenValid("token")).thenReturn(false);

        Document html = renderHTMLPage(DELETE_AUTHORS_REFERENCE);

        verify(this.antiSpamScriptService, never()).purgeAuthors(any(), anyMap());
        assertTrue(html.text().contains("Select the authors to delete on the AntiSpam page"), html.text());
    }

    @Test
    void displayTheDeletion() throws Exception
    {
        JobStatus jobStatus = mock(JobStatus.class);
        when(jobStatus.getState()).thenReturn(JobStatus.State.RUNNING);
        LogQueue log = new LogQueue();
        when(jobStatus.getLogTail()).thenReturn(log);
        when(this.antiSpamScriptService.getCurrentPurgeJobStatus()).thenReturn(jobStatus);
        this.stubRequest.put("purging", "true");

        Document html = renderHTMLPage(DELETE_AUTHORS_REFERENCE);
        // Once done, the page is reloaded to display the result.
        assertEquals("/xwiki/bin/view/AntiSpam/Code/DeleteAuthors?purging=true",
            html.select("#antispamDeleting").attr("data-done-url"), html.html());

        when(jobStatus.getState()).thenReturn(JobStatus.State.FINISHED);
        log.add(new LogEvent(new TranslationMarker("job.log.begin"), LogLevel.INFO, "Starting job", null, null));
        log.info("User [{}] has been deleted, with their changes and their events.", SPECIAL_NAME);
        log.error("Failed to delete user [{}].", "xwiki:XWiki.Other");
        html = renderHTMLPage(DELETE_AUTHORS_REFERENCE);

        assertTrue(html.select("#antispamDeleting, b").isEmpty(), html.html());
        assertEquals("Some authors couldn't be deleted: see below.", html.select(".box.errormessage").text());
        assertEquals(List.of("User [" + SPECIAL_NAME + "] has been deleted, with their changes and their events.",
            "Failed to delete user [xwiki:XWiki.Other]."), html.select("#antispamDeleteResult li").eachText());
    }

    private void mockEventCount(SimpleEventQuery query, String user, long count) throws Exception
    {
        SimpleEventQuery userQuery = mock(SimpleEventQuery.class);
        when(query.eq("user", user)).thenReturn(userQuery);
        when(this.antiSpamScriptService.countEvents(userQuery)).thenReturn(count);
    }

    private void submit(String... authors)
    {
        for (String author : authors) {
            this.stubRequest.put("author", author);
        }
        this.stubRequest.put("source", "keywords");
        this.stubRequest.put("form_token", "token");
    }

    private DocumentReference createDocument(String space, String name) throws Exception
    {
        DocumentReference reference = new DocumentReference("xwiki", space, name);
        this.xwiki.saveDocument(new XWikiDocument(reference), this.context);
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
