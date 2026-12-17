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

import java.util.Collection;
import java.util.List;
import java.util.Set;

import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.xwiki.contrib.antispam.script.AntiSpamScriptService;
import org.xwiki.csrf.script.CSRFTokenScriptService;
import org.xwiki.eventstream.query.SimpleEventQuery;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.wiki.descriptor.WikiDescriptor;
import org.xwiki.model.reference.LocalDocumentReference;
import org.xwiki.model.script.ModelScriptService;
import org.xwiki.script.service.ScriptService;
import org.xwiki.test.annotation.ComponentList;
import org.xwiki.test.page.HTML50ComponentList;
import org.xwiki.test.page.PageTest;
import org.xwiki.test.page.XWikiSyntax21ComponentList;
import org.xwiki.user.internal.document.CurrentUserReferenceResolver;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.xpn.xwiki.doc.XWikiDocument;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Page test for the document {@code AntiSpam.Code.UserChanges}.
 *
 * @version $Id$
 */
@ComponentList({
    CurrentUserReferenceResolver.class,
    ModelScriptService.class,
    TestLiveDataMacro.class
})
@HTML50ComponentList
@XWikiSyntax21ComponentList
class UserChangesPageTest extends PageTest
{
    private static final DocumentReference USER_CHANGES_REFERENCE =
        new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "UserChanges");

    private static final String SPECIAL = "\"/><b>y</b>{{/html}}";

    private AntiSpamScriptService antiSpamScriptService;

    @BeforeEach
    void setUp() throws Exception
    {
        this.antiSpamScriptService = mock(AntiSpamScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "antispam", this.antiSpamScriptService);
        when(this.antiSpamScriptService.createEventQuery()).thenAnswer(invocation -> new SimpleEventQuery());
        // No change by default, as the service answers for a user who changed nothing.
        when(this.antiSpamScriptService.getChanges(any(), any(Integer.class)))
            .thenReturn(new AuthorChanges(Set.of(), Set.of()));
        CSRFTokenScriptService csrfScriptService = mock(CSRFTokenScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "csrf", csrfScriptService);
        when(csrfScriptService.getToken()).thenReturn("token");
        // The domain of the wiki, which the URLs of its pages use.
        this.stubRequest.setServerName("localhost");

        loadPage(USER_CHANGES_REFERENCE);
    }

    @Test
    void displayTheForm() throws Exception
    {
        Document html = renderHTMLPage(USER_CHANGES_REFERENCE);

        assertEquals(1, html.select("form#antispamUserChanges input.suggest-users[name=user]").size(), html.html());
        // The disabled users are suggested too, since the spammers are disabled.
        assertEquals("true", html.select("#antispamUser").attr("data-include-inactive-users"), html.html());
        assertTrue(html.select("#antispamUserChangesResult, .test-livedata").isEmpty(), html.html());
        verify(this.antiSpamScriptService, never()).getChanges(any(), any(Integer.class));
    }

    @Test
    void displayTheChangesOfAUser() throws Exception
    {
        DocumentReference user = createUser("Spammer" + SPECIAL);
        DocumentReference spamPage = createDocument("Sandbox", "Spam" + SPECIAL);
        DocumentReference sharedPage = createDocument("Sandbox", "Shared");
        when(this.antiSpamScriptService.getChanges(user, 500))
            .thenReturn(new AuthorChanges(Set.of(spamPage), Set.of(sharedPage)));
        when(this.antiSpamScriptService.countEvents(any())).thenReturn(3L);
        this.stubRequest.put("user", "XWiki.Spammer" + SPECIAL);

        Document html = renderHTMLPage(USER_CHANGES_REFERENCE);

        assertTrue(html.select("b").isEmpty(), html.html());
        assertEquals("XWiki.Spammer" + SPECIAL, html.select("#antispamUser").attr("value"));
        assertEquals(user.toString(), html.select("#antispamUserChangesResult h3 a").text());
        // Each list of pages says what deleting the user does to them.
        assertEquals(List.of("Reverted or deleted with the user (1)", "Kept, to clean by hand (1)", "Events (3)"),
            html.select("#antispamUserChangesResult h4").eachText());
        assertEquals(spamPage.toString(), html.select("#antispamUserCleanablePages a").text());
        assertEquals(sharedPage.toString(), html.select("#antispamUserPagesChangedAfterwards a").text());
        // The user is deleted from the end of the tab, after a summary of what is deleted.
        assertEquals("Deleting this user deletes for good their profile with its history, their changes to 1 page and "
            + "their 3 events. The page changed by someone else afterwards is kept. The spam log entries are kept. You "
            + "can check the details before confirming.", html.select("#antispamDeleteUserSummary").text());
        assertEquals(user.toString(), html.select("#antispamDeleteUser input[name=author]").attr("value"));
        assertEquals("/xwiki/bin/view/AntiSpam/Code/DeleteAuthors", html.select("#antispamDeleteUser").attr("action"));
        List<String> order = html.select(".test-livedata, #antispamDeleteUser").eachAttr("id");
        assertEquals("antispamDeleteUser", order.get(order.size() - 1), html.html());
        assertEquals(List.of("antispamUserEvents", "antispamUserSpamLog"),
            html.select(".test-livedata").eachAttr("data-id"));
        // The events of the user.
        assertEquals("user=xwiki%3AXWiki.Spammer%22%2F%3E%3Cb%3Ey%3C%2Fb%3E%7B%7B%2Fhtml%7D%7D",
            html.select(".test-livedata[data-id=antispamUserEvents]").attr("data-sourceparameters"));
        // The spam log entries of the user, matched exactly, the braces escaped so that they can't end the macro. The
        // live table source filters only on the properties it is given, so the author is one, hidden.
        Element spamLogTable = html.selectFirst(".test-livedata[data-id=antispamUserSpamLog]");
        assertTrue(List.of(spamLogTable.attr("data-properties").split(",")).contains("author"), spamLogTable.html());
        String spamLog = spamLogTable.attr("data-content");
        assertEquals("false", new ObjectMapper().readTree(spamLog).at("/meta/propertyDescriptors/1/visible").asText());
        assertEquals("author", new ObjectMapper().readTree(spamLog).at("/meta/propertyDescriptors/1/id").asText());
        JsonNode spamLogFilter = new ObjectMapper().readTree(spamLog).at("/query/filters/0");
        assertEquals("author", spamLogFilter.get("property").asText());
        assertEquals("equals", spamLogFilter.at("/constraints/0/operator").asText());
        assertEquals(user.toString(), spamLogFilter.at("/constraints/0/value").asText());
        assertFalse(spamLog.contains("{{"), spamLog);
        assertTrue(html.select("#antispamUserNotFound").isEmpty(), html.html());
    }

    @Test
    void displayTheChangesOfAUserFromTheURLOfTheirProfile() throws Exception
    {
        DocumentReference user = createUser("Spammer 1.0");
        DocumentReference spamPage = createDocument("Sandbox", "Spam");
        when(this.antiSpamScriptService.getChanges(user, 500))
            .thenReturn(new AuthorChanges(Set.of(spamPage), Set.of()));
        // The URL of the profile on the domain of the wiki, with its query string and anchor.
        this.stubRequest.put("user", " HTTP://localhost:8080/xwiki/bin/view/XWiki/Spammer%201.0?viewer=history#top ");

        Document html = renderHTMLPage(USER_CHANGES_REFERENCE);

        assertEquals(user.toString(), html.select("#antispamUserChangesResult h3 a").text());
        assertEquals(spamPage.toString(), html.select("#antispamUserCleanablePages a").text());
        assertEquals(user.toString(), html.select("#antispamDeleteUser input[name=author]").attr("value"));
        // The field shows the user found, not the URL.
        assertEquals(user.toString(), html.select("#antispamUser").attr("value"));
    }

    @Test
    void displayTheChangesOfAUserFromTheURLOfTheirProfileInASubwiki() throws Exception
    {
        // The wiki named by the path, whose users don't exist here.
        this.stubRequest.put("user", "http://localhost:8080/xwiki/wiki/dev/view/XWiki/jdoe/");

        Document html = renderHTMLPage(USER_CHANGES_REFERENCE);

        verify(this.antiSpamScriptService).getChanges(new DocumentReference("dev", "XWiki", "jdoe"), 500);
        assertEquals("dev:XWiki.jdoe", html.select("#antispamUserChangesResult h3").text());
        assertEquals("dev:XWiki.jdoe", html.select("#antispamUser").attr("value"));
    }

    @ParameterizedTest
    @CsvSource({
        // Another action, a double slash and a trailing slash.
        "http://localhost/xwiki/bin/edit/XWiki//jdoe/, xwiki:XWiki.jdoe",
        // A nested space, and an encoded slash, which stays in the name.
        "https://localhost/bin/view/Users/Team/a%2Fb, xwiki:Users.Team.a/b",
        // A single name is a space, displayed by its home page.
        "http://localhost/xwiki/bin/view/Sandbox, xwiki:Sandbox.WebHome"
    })
    void displayTheChangesOfThePageOfAURL(String url, String expectedReference) throws Exception
    {
        this.stubRequest.put("user", url);

        Document html = renderHTMLPage(USER_CHANGES_REFERENCE);

        assertEquals(expectedReference, html.select("#antispamUserChangesResult h3").text());
        assertTrue(html.select("#antispamInvalidProfileURL").isEmpty(), html.html());
    }

    @Test
    void displayTheChangesOfAUserFromTheURLOfTheirProfileInASubwikiWithItsOwnDomain() throws Exception
    {
        this.componentManager.registerComponent(ScriptService.class, "wiki", new WikiScriptServiceStub());
        this.stubRequest.put("user", "https://Dev.Example.org/xwiki/bin/view/XWiki/jdoe");

        Document html = renderHTMLPage(USER_CHANGES_REFERENCE);

        assertEquals("dev:XWiki.jdoe", html.select("#antispamUserChangesResult h3").text());
    }

    @ParameterizedTest
    @ValueSource(strings = {
        // The domain of another wiki or site.
        "https://www.example.org/xwiki/bin/view/XWiki/jdoe",
        // A malformed encoding.
        "http://localhost/xwiki/bin/view/XWiki/100%",
        // Not the URL of a page.
        "http://localhost/xwiki/rest/wikis/xwiki",
        // Markup, displayed as text.
        "http://localhost/\"/><b>x</b>{{/html}}"
    })
    void refuseTheURLsThatAreNotOfAPageOfTheWiki(String url) throws Exception
    {
        this.stubRequest.put("user", url);

        Document html = renderHTMLPage(USER_CHANGES_REFERENCE);

        assertEquals(url + " isn't the URL of a page of this wiki: copy it from the address bar of the profile of the "
            + "user, or type the reference of the user (e.g. XWiki.jdoe).", html.select("#antispamInvalidProfileURL").text());
        assertEquals("", html.select("#antispamUser").attr("value"));
        assertTrue(html.select("#antispamUserChangesResult, .test-livedata").isEmpty(), html.html());
        verify(this.antiSpamScriptService, never()).getChanges(any(), any(Integer.class));
    }

    @Test
    void displayTheChangesOfAUserThatDoesNotExist() throws Exception
    {
        DocumentReference user = new DocumentReference("xwiki", "XWiki", "Missing");
        when(this.antiSpamScriptService.getChanges(user, 500)).thenReturn(new AuthorChanges(Set.of(), Set.of()));
        this.stubRequest.put("user", "Missing");

        Document html = renderHTMLPage(USER_CHANGES_REFERENCE);

        assertEquals("This user doesn't exist.", html.select("#antispamUserNotFound").text());
        assertTrue(html.select("#antispamDeleteUser").isEmpty(), html.html());
    }

    @Test
    void displayTheChangesOfAUserWhoseProfileIsGone() throws Exception
    {
        DocumentReference user = new DocumentReference("xwiki", "XWiki", "Gone");
        DocumentReference spamPage = createDocument("Sandbox", "Spam");
        when(this.antiSpamScriptService.getChanges(user, 500))
            .thenReturn(new AuthorChanges(Set.of(spamPage), Set.of()));
        this.stubRequest.put("user", "Gone");

        Document html = renderHTMLPage(USER_CHANGES_REFERENCE);

        assertEquals("This user doesn't exist. Their changes can still be deleted.",
            html.select("#antispamUserNotFound").text());
        assertEquals(user.toString(), html.select("#antispamDeleteUser input[name=author]").attr("value"));
    }

    @Test
    void displayThePagesToCleanByHandOfAUserAlreadyDeleted() throws Exception
    {
        DocumentReference user = new DocumentReference("xwiki", "XWiki", "Deleted");
        DocumentReference sharedPage = createDocument("Sandbox", "Shared");
        DocumentReference otherSharedPage = createDocument("Sandbox", "OtherShared");
        when(this.antiSpamScriptService.getChanges(user, 500))
            .thenReturn(new AuthorChanges(Set.of(), Set.of(sharedPage, otherSharedPage)));
        this.stubRequest.put("user", "Deleted");

        Document html = renderHTMLPage(USER_CHANGES_REFERENCE);

        // Only the pages changed by someone else afterwards are left: deleting the user would delete nothing.
        assertEquals("This user doesn't exist.", html.select("#antispamUserNotFound").text());
        assertEquals(2, html.select("#antispamUserPagesChangedAfterwards a").size(), html.html());
        assertTrue(html.select("#antispamDeleteUser, #antispamDeleteUserSummary").isEmpty(), html.html());
        assertEquals("Nothing is left to delete: the pages listed above, changed by someone else afterwards, are to "
            + "clean by hand.", html.select("#antispamNothingToDelete").text());
    }

    @Test
    void displayTheEventsOfAUserWhoseProfileIsGone() throws Exception
    {
        DocumentReference user = new DocumentReference("xwiki", "XWiki", "Gone");
        when(this.antiSpamScriptService.getChanges(user, 500)).thenReturn(new AuthorChanges(Set.of(), Set.of()));
        when(this.antiSpamScriptService.countEvents(any())).thenReturn(1L);
        this.stubRequest.put("user", "Gone");

        Document html = renderHTMLPage(USER_CHANGES_REFERENCE);

        assertEquals("Events (1)", html.select("#antispamUserEventsTitle").text());
        assertEquals("Deleting this user deletes for good their 1 event. The spam log entries are kept. You can check "
            + "the details before confirming.", html.select("#antispamDeleteUserSummary").text());
        assertEquals(user.toString(), html.select("#antispamDeleteUser input[name=author]").attr("value"));
    }

    @Test
    void displayTheChangesOfAProtectedUser() throws Exception
    {
        DocumentReference admin = createUser("Admin");
        when(this.antiSpamScriptService.getChanges(admin, 500)).thenReturn(new AuthorChanges(Set.of(), Set.of()));
        when(this.antiSpamScriptService.isProtectedUser(admin, USER_CHANGES_REFERENCE)).thenReturn(true);
        this.stubRequest.put("user", "Admin");

        Document html = renderHTMLPage(USER_CHANGES_REFERENCE);

        assertEquals("No page changed by this user.", html.select("#antispamUserChangesResult .noitems").text());
        assertTrue(html.select("#antispamDeleteUser").isEmpty(), html.html());
        assertTrue(html.text().contains("The user is protected, so it cannot be deleted."), html.text());
    }

    private DocumentReference createUser(String name) throws Exception
    {
        DocumentReference reference = new DocumentReference("xwiki", "XWiki", name);
        XWikiDocument document = new XWikiDocument(reference);
        document.newXObject(new LocalDocumentReference("XWiki", "XWikiUsers"), this.context);
        this.xwiki.saveDocument(document, this.context);
        return reference;
    }

    private DocumentReference createDocument(String space, String name) throws Exception
    {
        DocumentReference reference = new DocumentReference("xwiki", space, name);
        this.xwiki.saveDocument(new XWikiDocument(reference), this.context);
        return reference;
    }

    /**
     * The wiki script service, listing a subwiki with its own domain.
     */
    public static class WikiScriptServiceStub implements ScriptService
    {
        /**
         * @return the descriptors of the wikis
         */
        public Collection<WikiDescriptor> getAll()
        {
            return List.of(new WikiDescriptor("xwiki", "localhost"), new WikiDescriptor("dev", "dev.example.org"));
        }
    }
}
