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
import java.util.Collections;
import java.util.List;

import org.jsoup.nodes.Document;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.container.servlet.HttpServletRequestStub;
import org.xwiki.container.servlet.HttpServletResponseStub;
import org.xwiki.contrib.antispam.script.AntiSpamScriptService;
import org.xwiki.job.event.status.JobStatus;
import org.xwiki.logging.LogLevel;
import org.xwiki.logging.tail.LogTail;
import org.xwiki.csrf.script.CSRFTokenScriptService;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.rendering.configuration.ExtendedRenderingConfiguration;
import org.xwiki.rendering.internal.macro.DefaultMacroIdFactory;
import org.xwiki.rendering.internal.macro.message.ErrorMessageMacro;
import org.xwiki.rendering.internal.macro.message.InfoMessageMacro;
import org.xwiki.rendering.internal.macro.message.SuccessMessageMacro;
import org.xwiki.rendering.internal.macro.message.WarningMessageMacro;
import org.xwiki.rendering.internal.syntax.SyntaxConverter;
import org.xwiki.rendering.internal.util.XWikiSyntaxEscaper;
import org.xwiki.rendering.macro.MacroCategoryManager;
import org.xwiki.rendering.script.RenderingScriptService;
import org.xwiki.script.service.ScriptService;
import org.xwiki.test.annotation.ComponentList;
import org.xwiki.test.junit5.mockito.MockComponent;
import org.xwiki.test.page.HTML50ComponentList;
import org.xwiki.test.page.PageTest;
import org.xwiki.test.page.XWikiSyntax21ComponentList;

import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.web.XWikiServletRequestStub;
import com.xpn.xwiki.web.XWikiServletResponseStub;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Page test for the document {@code AntiSpam.Code.CleanInactiveUsers}.
 *
 * @version $Id$
 */
@ComponentList({
    RenderingScriptService.class,
    DefaultMacroIdFactory.class,
    XWikiSyntaxEscaper.class,
    SyntaxConverter.class,
    InfoMessageMacro.class,
    WarningMessageMacro.class,
    ErrorMessageMacro.class,
    SuccessMessageMacro.class
})
@HTML50ComponentList
@XWikiSyntax21ComponentList
class CleanInactiveUsersPageTest extends PageTest
{
    private static final DocumentReference CLEAN_INACTIVE_USERS_REFERENCE =
        new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "CleanInactiveUsers");

    @MockComponent
    private ExtendedRenderingConfiguration extendedRenderingConfiguration;

    @MockComponent
    private MacroCategoryManager macroCategoryManager;

    private static final DocumentReference USER1 = new DocumentReference("xwiki", "XWiki", "User1");

    private static final DocumentReference USER2 = new DocumentReference("xwiki", "XWiki", "User2");

    private AntiSpamScriptService antiSpamScriptService;

    private HttpServletRequestStub postRequest;

    @BeforeEach
    void setUp() throws Exception
    {
        this.antiSpamScriptService = mock(AntiSpamScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "antispam", this.antiSpamScriptService);

        CSRFTokenScriptService csrfScriptService = mock(CSRFTokenScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "csrf", csrfScriptService);
        when(csrfScriptService.getToken()).thenReturn("token");
        when(csrfScriptService.isTokenValid("token")).thenReturn(true);

        loadPage(CLEAN_INACTIVE_USERS_REFERENCE);
    }

    @Test
    void displayInactiveUsersWithSpecialCharactersInReferences() throws Exception
    {
        DocumentReference userReference =
            new DocumentReference("xwiki", "XWiki", "a]]{{info}}x{{/info}}<b>y</b>}}}[[z");
        this.xwiki.saveDocument(new XWikiDocument(userReference), this.context);
        when(this.antiSpamScriptService.getInactiveAuthors(30, true, 50))
            .thenReturn(Collections.singletonList(userReference));

        Document html = renderHTMLPage(CLEAN_INACTIVE_USERS_REFERENCE);

        assertTrue(html.select(".box.infomessage").isEmpty(), html.html());
        assertTrue(html.select("b").isEmpty(), html.html());
        assertEquals(userReference.toString(), html.select("#inactiveUsersList li label").text(), html.html());
        // All the users are selected by default, and the deletion is sent with POST, to not be replayed on reload.
        assertEquals(userReference.toString(), html.select("#inactiveUsersList input[checked]").val());
        assertEquals("post", html.select("form#inactiveUsers").attr("method"));
        assertEquals("btn btn-danger", html.select("input[name=deleteInactiveUsers]").attr("class"), html.html());
    }

    @Test
    void displayFormWithSpecialCharactersInLimitParameter() throws Exception
    {
        String limit = "\"/>{{/html}}{{info}}x{{/info}}<b>y</b>";
        this.stubRequest.put("limit", limit);

        Document html = renderHTMLPage(CLEAN_INACTIVE_USERS_REFERENCE);

        assertTrue(html.select(".box.infomessage").isEmpty(), html.html());
        assertTrue(html.select("b").isEmpty(), html.html());
        assertEquals(limit, html.select("form input[name=limit]").attr("value"), html.html());
    }

    @Test
    void askConfirmationForTheSelectedUsers() throws Exception
    {
        when(this.antiSpamScriptService.getInactiveAuthors(30, true, 50)).thenReturn(List.of(USER1, USER2));
        post("deleteInactiveUsers", USER2.toString());

        Document html = renderHTMLPage(CLEAN_INACTIVE_USERS_REFERENCE);

        assertEquals(USER2.toString(), html.select("#inactiveUsersToDelete li").text(), html.html());
        assertEquals(USER2.toString(), html.select("#inactiveUsersToDelete input[name=user]").val());
        assertFalse(html.select("input[name=confirmDelete]").isEmpty(), html.html());
        verify(this.antiSpamScriptService, never()).cleanAuthors(any(), anyBoolean());
    }

    @Test
    void deleteTheSelectedUsersOnceConfirmed() throws Exception
    {
        when(this.antiSpamScriptService.getInactiveAuthors(30, true, 50)).thenReturn(List.of(USER1, USER2));
        List<String> redirects = new ArrayList<>();
        this.context.setResponse(new XWikiServletResponseStub(new HttpServletResponseStub()
        {
            @Override
            public void sendRedirect(String location)
            {
                redirects.add(location);
            }
        }));
        // A user who isn't inactive anymore is not deleted.
        post("confirmDelete", USER2.toString(), "xwiki:XWiki.Active");

        renderHTMLPage(CLEAN_INACTIVE_USERS_REFERENCE);

        verify(this.antiSpamScriptService).cleanAuthors(List.of(USER2), true);
        // Redirect so that reloading the page doesn't delete again.
        assertEquals(List.of("/xwiki/bin/view/AntiSpam/Code/CleanInactiveUsers?deleted=true"), redirects);
    }

    @Test
    void noDeletionWithoutPost() throws Exception
    {
        when(this.antiSpamScriptService.getInactiveAuthors(30, true, 50)).thenReturn(List.of(USER1));
        // E.g. an old URL of the deletion, opened again from the browser history.
        this.stubRequest.put("confirmDelete", "Confirm Delete");
        this.stubRequest.put("user", USER1.toString());
        this.stubRequest.put("form_token", "token");

        Document html = renderHTMLPage(CLEAN_INACTIVE_USERS_REFERENCE);

        verify(this.antiSpamScriptService, never()).cleanAuthors(any(), anyBoolean());
        assertEquals(USER1.toString(), html.select("#inactiveUsersList li label").text(), html.html());
    }

    @Test
    void noDeletionWithInvalidToken() throws Exception
    {
        when(this.antiSpamScriptService.getInactiveAuthors(30, true, 50)).thenReturn(List.of(USER1));
        postWithToken("invalid", "confirmDelete", USER1.toString());

        Document html = renderHTMLPage(CLEAN_INACTIVE_USERS_REFERENCE);

        verify(this.antiSpamScriptService, never()).cleanAuthors(any(), anyBoolean());
        assertTrue(html.select("div.box.errormessage").text().contains("the request has expired"), html.html());
        assertEquals(1, html.select("#inactiveUsersList li").size(), html.html());
    }

    @Test
    void askToSelectUsersWhenNoneIsSelected() throws Exception
    {
        when(this.antiSpamScriptService.getInactiveAuthors(30, true, 50)).thenReturn(List.of(USER1, USER2));
        post("deleteInactiveUsers");

        Document html = renderHTMLPage(CLEAN_INACTIVE_USERS_REFERENCE);

        assertEquals("Please select the users to delete.", html.select("div.box.warningmessage").text(),
            html.html());
        assertEquals(2, html.select("#inactiveUsersList li").size(), html.html());
        // The selection submitted is kept, rather than selecting all the users again.
        assertTrue(html.select("#inactiveUsersList input[checked]").isEmpty(), html.html());
        assertTrue(html.select("#inactiveUsersToDelete").isEmpty(), html.html());
    }

    @Test
    void keepTheLimitWhenDeleting() throws Exception
    {
        when(this.antiSpamScriptService.getInactiveAuthors(30, true, 10)).thenReturn(List.of(USER1));
        List<String> redirects = recordRedirects();
        post("confirmDelete", USER1.toString());
        this.postRequest.put("limit", "10");

        renderHTMLPage(CLEAN_INACTIVE_USERS_REFERENCE);

        verify(this.antiSpamScriptService).cleanAuthors(List.of(USER1), true);
        assertEquals(List.of("/xwiki/bin/view/AntiSpam/Code/CleanInactiveUsers?deleted=true&limit=10"), redirects);
    }

    @Test
    void displayTheResultOfTheDeletion() throws Exception
    {
        JobStatus jobStatus = mock(JobStatus.class);
        when(jobStatus.getState()).thenReturn(JobStatus.State.FINISHED);
        LogTail logTail = mock(LogTail.class);
        when(jobStatus.getLogTail()).thenReturn(logTail);
        when(this.antiSpamScriptService.getCurrentCleanAuthorJobStatus()).thenReturn(jobStatus);
        this.stubRequest.put("deleted", "true");

        Document html = renderHTMLPage(CLEAN_INACTIVE_USERS_REFERENCE);
        assertEquals("The selected users have been deleted.", html.select("div.box.successmessage").text(),
            html.html());
        assertEquals("No inactive user found!", html.select("#noInactiveUser").text(), html.html());

        // The message is displayed above the inactive users left.
        when(this.antiSpamScriptService.getInactiveAuthors(30, true, 50)).thenReturn(List.of(USER1));
        html = renderHTMLPage(CLEAN_INACTIVE_USERS_REFERENCE);
        assertEquals("The selected users have been deleted.", html.select("div.box.successmessage").text(),
            html.html());
        assertEquals(USER1.toString(), html.select("#inactiveUsersList li label").text(), html.html());

        when(logTail.hasLogLevel(LogLevel.ERROR)).thenReturn(true);
        html = renderHTMLPage(CLEAN_INACTIVE_USERS_REFERENCE);
        assertTrue(html.select(".box.successmessage").isEmpty(), html.html());
        assertTrue(html.select(".box.errormessage").text().startsWith("The deletion of the selected users failed"),
            html.html());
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

    private void post(String action, String... users)
    {
        postWithToken("token", action, users);
    }

    private void postWithToken(String token, String action, String... users)
    {
        this.postRequest = new HttpServletRequestStub()
        {
            @Override
            public String getMethod()
            {
                return "POST";
            }
        };
        this.postRequest.put(action, action);
        for (String user : users) {
            this.postRequest.put("user", user);
        }
        this.postRequest.put("form_token", token);
        this.context.setRequest(new XWikiServletRequestStub(this.postRequest));
    }
}
