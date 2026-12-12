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
import java.util.List;
import java.util.stream.Collectors;

import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.contrib.antispam.script.AntiSpamScriptService;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.rendering.internal.macro.message.InfoMessageMacro;
import org.xwiki.script.service.ScriptService;
import org.xwiki.test.annotation.ComponentList;
import org.xwiki.test.page.HTML50ComponentList;
import org.xwiki.test.page.PageTest;
import org.xwiki.test.page.XWikiSyntax21ComponentList;

import com.xpn.xwiki.doc.XWikiDocument;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Page test for the document {@code AntiSpam.SpamLog.WebHome}.
 *
 * @version $Id$
 */
@ComponentList({
    InfoMessageMacro.class
})
@HTML50ComponentList
@XWikiSyntax21ComponentList
class SpamLogPageTest extends PageTest
{
    private static final DocumentReference SPAM_LOG_REFERENCE =
        new DocumentReference("xwiki", Arrays.asList("AntiSpam", "SpamLog"), "WebHome");

    private static final String SPECIAL_TEXT = "{{/html}}{{info}}x{{/info}}<b>y</b>";

    private AntiSpamScriptService antiSpamScriptService;

    @BeforeEach
    void setUp() throws Exception
    {
        this.antiSpamScriptService = mock(AntiSpamScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "antispam", this.antiSpamScriptService);
        loadPage(SPAM_LOG_REFERENCE);
    }

    @Test
    void displayEntries() throws Exception
    {
        DocumentReference authorReference = new DocumentReference("xwiki", "XWiki", SPECIAL_TEXT + " user");
        this.xwiki.saveDocument(new XWikiDocument(authorReference), this.context);
        DocumentReference documentReference = new DocumentReference("xwiki", "Sandbox", SPECIAL_TEXT + " gone");
        SpamLogEntry scanEntry = new SpamLogEntry(authorReference, documentReference, SpamLogEntry.Reason.KEYWORDS,
            SpamLogEntry.Source.SCAN);
        scanEntry.setMatchedContent(Collections.singletonMap(SPECIAL_TEXT, "around " + SPECIAL_TEXT));
        SpamLogEntry saveEntry = new SpamLogEntry(null, documentReference, SpamLogEntry.Reason.IP_ADDRESS,
            SpamLogEntry.Source.SAVE).setIP("203.0.113.3").setUserDisabled(true);
        when(this.antiSpamScriptService.getLogEntries(0, 50, false)).thenReturn(Arrays.asList(scanEntry, saveEntry));

        Document html = renderHTMLPage(SPAM_LOG_REFERENCE);

        assertTrue(html.select(".xwikirenderingerror").isEmpty(), html.html());
        assertTrue(html.select(".box.infomessage").isEmpty(), html.html());
        assertTrue(html.select("b").isEmpty(), html.html());
        List<List<String>> rows = html.select("#spamLog tbody tr").stream()
            .map(row -> row.select("td").stream().skip(1).map(Element::text).collect(Collectors.toList()))
            .collect(Collectors.toList());
        assertEquals(Arrays.asList(
            Arrays.asList(authorReference.toString(), documentReference.toString(), "Spam keywords",
                SPECIAL_TEXT + " [...around " + SPECIAL_TEXT + "...]", "", "Found by a scan, to review"),
            Arrays.asList("Guest", documentReference.toString(), "Spammer IP address", "", "203.0.113.3",
                "Save cancelled, user disabled")), rows);
        // Only existing pages are linked.
        assertEquals(Arrays.asList(authorReference.toString()),
            html.select("#spamLog a").stream().map(Element::text).collect(Collectors.toList()));
        assertEquals("warning", html.select("#spamLog tbody tr").get(0).className());
    }

    @Test
    void displayEntriesToReview() throws Exception
    {
        this.request.put("toReview", "true");
        this.request.put("offset", "50");
        when(this.antiSpamScriptService.getLogEntries(50, 50, true)).thenReturn(Collections.emptyList());

        Document html = renderHTMLPage(SPAM_LOG_REFERENCE);

        String text = html.text();
        assertTrue(text.contains("Showing the spam left in pages by protected users"), text);
        assertTrue(text.contains("No entries"), text);
        assertEquals("Newer Entries", html.select("a.button").text());
        assertTrue(html.select("a.button").attr("href").contains("toReview=true"), html.html());
    }
}
