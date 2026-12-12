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
package org.xwiki.antispam.test.po;

import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

import org.openqa.selenium.By;
import org.openqa.selenium.WebElement;
import org.xwiki.model.reference.LocalDocumentReference;
import org.xwiki.test.ui.po.ViewPage;

/**
 * Represents the Spam Log page of the AntiSpam application.
 *
 * @version $Id$
 * @since 1.14
 */
public class AntiSpamLogPage extends ViewPage
{
    private static final LocalDocumentReference SPAM_LOG_REFERENCE =
        new LocalDocumentReference(Arrays.asList("AntiSpam", "SpamLog"), "WebHome");

    /**
     * An entry of the spam log, as displayed.
     */
    public static class Entry
    {
        private final List<String> cells;

        Entry(List<String> cells)
        {
            this.cells = cells;
        }

        /**
         * @return the author of the spam
         */
        public String getAuthor()
        {
            return this.cells.get(1);
        }

        /**
         * @return the page containing the spam
         */
        public String getPage()
        {
            return this.cells.get(2);
        }

        /**
         * @return why the content was considered as spam
         */
        public String getReason()
        {
            return this.cells.get(3);
        }

        /**
         * @return the text that matched, with the content around it
         */
        public String getMatches()
        {
            return this.cells.get(4);
        }

        /**
         * @return what happened (e.g. "Save cancelled, user disabled")
         */
        public String getOutcome()
        {
            return this.cells.get(6);
        }
    }

    /**
     * @return the Spam Log page
     */
    public static AntiSpamLogPage gotoPage()
    {
        getUtil().gotoPage(SPAM_LOG_REFERENCE);
        return new AntiSpamLogPage();
    }

    /**
     * @return the Spam Log page, only displaying the spam to review
     */
    public static AntiSpamLogPage gotoPageToReview()
    {
        getUtil().gotoPage(SPAM_LOG_REFERENCE, "view", "toReview=true");
        return new AntiSpamLogPage();
    }

    /**
     * @param page the page containing the spam, as displayed
     * @return the displayed entries for the passed page, most recent first
     */
    public List<Entry> getEntries(String page)
    {
        return getEntries().stream().filter(entry -> page.equals(entry.getPage())).collect(Collectors.toList());
    }

    /**
     * @return the displayed entries, most recent first
     */
    public List<Entry> getEntries()
    {
        return getDriver().findElementsWithoutWaiting(By.cssSelector("#spamLog tbody tr")).stream()
            .map(row -> new Entry(row.findElements(By.tagName("td")).stream().map(WebElement::getText)
                .collect(Collectors.toList())))
            .collect(Collectors.toList());
    }
}
