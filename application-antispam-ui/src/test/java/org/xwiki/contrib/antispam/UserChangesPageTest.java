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

import java.util.List;
import java.util.Set;

import org.jsoup.nodes.Document;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.contrib.antispam.script.AntiSpamScriptService;
import org.xwiki.csrf.script.CSRFTokenScriptService;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.script.ModelScriptService;
import org.xwiki.script.service.ScriptService;
import org.xwiki.test.annotation.ComponentList;
import org.xwiki.test.page.HTML50ComponentList;
import org.xwiki.test.page.PageTest;
import org.xwiki.test.page.XWikiSyntax21ComponentList;
import org.xwiki.user.internal.document.CurrentUserReferenceResolver;

import com.xpn.xwiki.doc.XWikiDocument;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
        CSRFTokenScriptService csrfScriptService = mock(CSRFTokenScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "csrf", csrfScriptService);
        when(csrfScriptService.getToken()).thenReturn("token");

        loadPage(USER_CHANGES_REFERENCE);
    }

    @Test
    void displayTheForm() throws Exception
    {
        Document html = renderHTMLPage(USER_CHANGES_REFERENCE);

        assertEquals(1, html.select("form#antispamUserChanges input.suggest-users[name=user]").size(), html.html());
        assertTrue(html.select("#antispamUserChangesResult, .test-livedata").isEmpty(), html.html());
        verify(this.antiSpamScriptService, never()).getChanges(any(), any(Integer.class));
    }

    @Test
    void displayTheChangesOfAUser() throws Exception
    {
        DocumentReference user = createDocument("XWiki", "Spammer" + SPECIAL);
        DocumentReference spamPage = createDocument("Sandbox", "Spam" + SPECIAL);
        DocumentReference sharedPage = createDocument("Sandbox", "Shared");
        when(this.antiSpamScriptService.getChanges(user, 500))
            .thenReturn(new AuthorChanges(Set.of(spamPage), Set.of(sharedPage)));
        this.stubRequest.put("user", "XWiki.Spammer" + SPECIAL);

        Document html = renderHTMLPage(USER_CHANGES_REFERENCE);

        assertTrue(html.select("b").isEmpty(), html.html());
        assertEquals("XWiki.Spammer" + SPECIAL, html.select("#antispamUser").attr("value"));
        assertEquals(user.toString(), html.select("#antispamUserChangesResult h3 a").text());
        assertEquals(spamPage.toString(), html.select("#antispamUserCleanablePages a").text());
        assertEquals(sharedPage.toString(), html.select("#antispamUserPagesChangedAfterwards a").text());
        assertEquals(user.toString(), html.select("#antispamDeleteUser input[name=author]").attr("value"));
        assertEquals("/xwiki/bin/view/AntiSpam/Code/DeleteAuthors", html.select("#antispamDeleteUser").attr("action"));
        // The events of the user.
        assertEquals("user=xwiki%3AXWiki.Spammer%22%2F%3E%3Cb%3Ey%3C%2Fb%3E%7B%7B%2Fhtml%7D%7D",
            html.select(".test-livedata").attr("data-sourceparameters"));
    }

    @Test
    void displayTheChangesOfAProtectedUser() throws Exception
    {
        DocumentReference admin = new DocumentReference("xwiki", "XWiki", "Admin");
        when(this.antiSpamScriptService.getChanges(admin, 500)).thenReturn(new AuthorChanges(Set.of(), Set.of()));
        when(this.antiSpamScriptService.isProtectedUser(admin, USER_CHANGES_REFERENCE)).thenReturn(true);
        this.stubRequest.put("user", "Admin");

        Document html = renderHTMLPage(USER_CHANGES_REFERENCE);

        assertEquals("No page changed by this user.", html.select("#antispamUserChangesResult .noitems").text());
        assertTrue(html.select("#antispamDeleteUser").isEmpty(), html.html());
        assertTrue(html.text().contains("The user is protected, so it cannot be deleted."), html.text());
    }

    private DocumentReference createDocument(String space, String name) throws Exception
    {
        DocumentReference reference = new DocumentReference("xwiki", space, name);
        this.xwiki.saveDocument(new XWikiDocument(reference), this.context);
        return reference;
    }
}
