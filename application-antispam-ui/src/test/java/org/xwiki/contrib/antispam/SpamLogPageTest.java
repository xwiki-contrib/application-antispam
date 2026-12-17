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

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.regex.Pattern;

import org.apache.commons.lang3.StringUtils;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.test.annotation.ComponentList;
import org.xwiki.test.page.HTML50ComponentList;
import org.xwiki.test.page.PageTest;
import org.xwiki.test.page.XWikiSyntax21ComponentList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Page test for the document {@code AntiSpam.Code.SpamLog.WebHome}.
 *
 * @version $Id$
 */
@ComponentList({
    TestLiveDataMacro.class
})
@HTML50ComponentList
@XWikiSyntax21ComponentList
class SpamLogPageTest extends PageTest
{
    private static final DocumentReference SPAM_LOG_REFERENCE =
        new DocumentReference("xwiki", List.of("AntiSpam", "Code", "SpamLog"), "WebHome");

    @BeforeEach
    void setUp() throws Exception
    {
        loadPage(SPAM_LOG_REFERENCE);
    }

    @Test
    void displayAllTheEntries() throws Exception
    {
        assertEquals("", getFilters());
    }

    @Test
    void displayTheIntroduction() throws Exception
    {
        Document html = renderHTMLPage(SPAM_LOG_REFERENCE);

        // A single paragraph, without any line break in the middle of a sentence.
        Element introduction = html.selectFirst("p");
        assertTrue(introduction.text().startsWith("The spam found when pages are saved, which is blocked, and by the "
            + "scans of the existing pages. The entries To review are spam that a scan left in the page, since its "
            + "author is protected or since the last change of the page didn't add it"),
            html.html());
        assertTrue(introduction.select("br").isEmpty(), introduction.html());
    }

    @Test
    void displayWhoReviewedEachEntry() throws Exception
    {
        Document html = renderHTMLPage(SPAM_LOG_REFERENCE);

        // The reviewer is displayed, e.g. the administrator who deleted the author: only the IP address and the note
        // of the review are hidden.
        String content = html.select(".test-livedata[data-id=spamLog]").attr("data-content");
        List<String> hiddenColumns = Pattern.compile("\\{\"id\": \"(\\w+)\", \"visible\": false}").matcher(content)
            .results().map(match -> match.group(1)).toList();
        assertEquals(List.of("ip", "reviewNote"), hiddenColumns, content);
    }

    @Test
    void displayTheEntriesToReview() throws Exception
    {
        this.stubRequest.put("toReview", "true");

        assertEquals("status=to_review", getFilters());
    }

    @Test
    void displayTheEntriesOfASourceSinceADate() throws Exception
    {
        // As the statistics of the home page count them.
        this.stubRequest.put("source", "save");
        this.stubRequest.put("since", "1797000000000");
        long renderingTime = System.currentTimeMillis();

        String filters = getFilters();

        // A range of ISO 8601 dates, which the date filter of the Live Data displays.
        assertTrue(filters.startsWith("source=save&date="), filters);
        String[] range = URLDecoder.decode(StringUtils.substringAfter(filters, "date="), StandardCharsets.UTF_8)
            .split("/");
        assertEquals(1797000000000L, OffsetDateTime.parse(range[0]).toInstant().toEpochMilli());
        // The range includes the entries saved during the current second.
        assertTrue(OffsetDateTime.parse(range[1]).toInstant().toEpochMilli() > renderingTime, filters);
    }

    @Test
    void ignoreTheUnknownSourcesAndDates() throws Exception
    {
        this.stubRequest.put("source", "save&status=to_review");
        this.stubRequest.put("since", "yesterday");

        assertEquals("", getFilters());
    }

    private String getFilters() throws Exception
    {
        Document html = renderHTMLPage(SPAM_LOG_REFERENCE);
        return html.select(".test-livedata[data-id=spamLog]").attr("data-filters");
    }
}
