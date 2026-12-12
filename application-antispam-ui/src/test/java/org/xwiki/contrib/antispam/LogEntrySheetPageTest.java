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
import java.util.Date;

import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.csrf.script.CSRFTokenScriptService;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.script.ModelScriptService;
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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Page test for the document {@code AntiSpam.LogEntrySheet}, which displays an entry of the spam log and records its
 * review.
 *
 * @version $Id$
 */
@ComponentList({
    InfoMessageMacro.class,
    ErrorMessageMacro.class,
    SuccessMessageMacro.class,
    CurrentUserReferenceResolver.class,
    ModelScriptService.class
})
@HTML50ComponentList
@XWikiSyntax21ComponentList
class LogEntrySheetPageTest extends PageTest
{
    private static final DocumentReference SHEET_REFERENCE =
        new DocumentReference("xwiki", "AntiSpam", "LogEntrySheet");

    private static final DocumentReference LOG_ENTRY_CLASS_REFERENCE =
        new DocumentReference("xwiki", "AntiSpam", "LogEntryClass");

    private static final String SPECIAL_TEXT = "{{/html}}{{info}}x{{/info}}<b>y</b>";

    private static final String STATUS = "status";

    @BeforeEach
    void setUp() throws Exception
    {
        CSRFTokenScriptService csrfScriptService = mock(CSRFTokenScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "csrf", csrfScriptService);
        when(csrfScriptService.getToken()).thenReturn("token");
        when(csrfScriptService.isTokenValid("token")).thenReturn(true);

        loadPage(LOG_ENTRY_CLASS_REFERENCE);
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
    }

    @Test
    void review() throws Exception
    {
        allowEdit();
        this.request.put("review", "Save the review");
        this.request.put("form_token", "token");
        this.request.put(STATUS, "not_spam");
        this.request.put("note", "Legitimate support " + SPECIAL_TEXT);

        Document html = render();

        assertTrue(html.text().contains("The review has been saved."), html.text());
        BaseObject entry = this.xwiki.getDocument(SHEET_REFERENCE, this.context).getXObject(LOG_ENTRY_CLASS_REFERENCE);
        assertEquals("not_spam", entry.getStringValue(STATUS));
        assertEquals("Legitimate support " + SPECIAL_TEXT, entry.getLargeStringValue("reviewNote"));
        assertEquals("xwiki:XWiki.Admin", entry.getStringValue("reviewer"));
        assertNotNull(entry.getDateValue("reviewDate"));
        assertEquals("not_spam", html.select("#spamLogEntryReview input[checked]").attr("value"));
        assertTrue(html.select("b").isEmpty(), html.html());
    }

    @Test
    void reviewWithInvalidToken() throws Exception
    {
        allowEdit();
        this.request.put("review", "Save the review");
        this.request.put("form_token", "invalid");
        this.request.put(STATUS, "spam");

        Document html = render();

        assertTrue(html.text().contains("the request has expired"), html.text());
        assertEquals(Arrays.asList("to_review"), Arrays.asList(this.xwiki.getDocument(SHEET_REFERENCE, this.context)
            .getXObject(LOG_ENTRY_CLASS_REFERENCE).getStringValue(STATUS)));
    }

    private void allowEdit() throws Exception
    {
        this.context.setUserReference(new DocumentReference("xwiki", "XWiki", "Admin"));
        when(this.oldcore.getMockRightService().hasAccessLevel(eq("edit"), any(), any(), any())).thenReturn(true);
        when(this.oldcore.getMockContextualAuthorizationManager().hasAccess(Right.EDIT, SHEET_REFERENCE))
            .thenReturn(true);
        when(this.oldcore.getMockAuthorizationManager().hasAccess(eq(Right.EDIT), any(), eq(SHEET_REFERENCE)))
            .thenReturn(true);
    }

    private Document render() throws Exception
    {
        // Render the sheet holding the entry, not the one in the XAR.
        XWikiDocument sheet = this.xwiki.getDocument(SHEET_REFERENCE, this.context);
        this.context.setDoc(sheet);
        return renderHTMLPage(sheet);
    }
}
