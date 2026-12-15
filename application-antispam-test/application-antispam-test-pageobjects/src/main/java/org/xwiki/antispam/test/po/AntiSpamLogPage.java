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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

import org.openqa.selenium.By;
import org.xwiki.livedata.test.po.LiveDataElement;
import org.xwiki.livedata.test.po.TableLayoutElement;
import org.xwiki.model.reference.LocalDocumentReference;
import org.xwiki.test.ui.po.ViewPage;

/**
 * Represents the {@code AntiSpam.Code.SpamLog.WebHome} page, which lists the entries of the spam log.
 *
 * @version $Id$
 */
public class AntiSpamLogPage extends ViewPage
{
    private static final LocalDocumentReference SPAM_LOG_REFERENCE =
        new LocalDocumentReference(Arrays.asList("AntiSpam", "Code", "SpamLog"), "WebHome");

    private final TableLayoutElement table;

    /**
     * An entry of the spam log, as displayed.
     */
    public static class Entry
    {
        private final String author;

        private final String page;

        private final String reason;

        private final String matches;

        private final String source;

        private final String userDisabled;

        private final String status;

        Entry(TableLayoutElement table, int row)
        {
            this.author = table.getCell("Author", row).getText();
            this.page = table.getCell("Page", row).getText();
            this.reason = table.getCell("Reason", row).getText();
            this.matches = table.getCell("Matches", row).getText();
            this.source = table.getCell("Source", row).getText();
            this.userDisabled = table.getCell("User Disabled", row).getText();
            this.status = table.getCell("Status", row).getText();
        }

        /**
         * @return the reference of the author, "Guest" for the guest user
         */
        public String getAuthor()
        {
            return this.author;
        }

        /**
         * @return the reference of the page holding the spam
         */
        public String getPage()
        {
            return this.page;
        }

        /**
         * @return why the content was considered as spam
         */
        public String getReason()
        {
            return this.reason;
        }

        /**
         * @return the matched content
         */
        public String getMatches()
        {
            return this.matches;
        }

        /**
         * @return when the spam was found: "Save cancelled" or "Found by a scan"
         */
        public String getSource()
        {
            return this.source;
        }

        /**
         * @return "Yes" if the author has been disabled, "No" otherwise
         */
        public String getUserDisabled()
        {
            return this.userDisabled;
        }

        /**
         * @return where the handling of the spam stands (e.g. "To review")
         */
        public String getStatus()
        {
            return this.status;
        }
    }

    /**
     * Wait for the entries to be displayed.
     */
    public AntiSpamLogPage()
    {
        this.table = new LiveDataElement("spamLog").getTableLayout();
    }

    /**
     * @return the spam log page, after navigating to it
     */
    public static AntiSpamLogPage gotoPage()
    {
        getUtil().gotoPage(SPAM_LOG_REFERENCE);
        return new AntiSpamLogPage();
    }

    /**
     * @return the spam log page showing only the entries to review, after navigating to it
     */
    public static AntiSpamLogPage gotoPageToReview()
    {
        getUtil().gotoPage(SPAM_LOG_REFERENCE, "view", "toReview=true");
        return new AntiSpamLogPage();
    }

    /**
     * @param page the reference of a page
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
        List<Entry> entries = new ArrayList<>();
        for (int row = 1; row <= this.table.countRows(); row++) {
            entries.add(new Entry(this.table, row));
        }
        return entries;
    }

    /**
     * @return {@code true} if the page links to the spam log of versions older than 1.14.0
     */
    public boolean hasOldLogLink()
    {
        return !getDriver().findElementsWithoutWaiting(
            By.cssSelector("#xwikicontent a[href*='AntiSpam/Code/Logs']")).isEmpty();
    }

    /**
     * @param page the reference of a page
     * @return the page of the most recent entry for the passed page, after opening it to review it
     */
    public AntiSpamLogEntryPage openEntry(String page)
    {
        List<Entry> entries = getEntries();
        for (int i = 0; i < entries.size(); i++) {
            if (page.equals(entries.get(i).getPage())) {
                return openEntry(i + 1);
            }
        }
        throw new IllegalArgumentException(String.format("No entry for page [%s]", page));
    }

    /**
     * @param row the position of the entry in the list, starting at 1
     * @return the page of the entry, after opening it to review it
     */
    public AntiSpamLogEntryPage openEntry(int row)
    {
        getDriver().addPageNotYetReloadedMarker();
        this.table.getCell("Date", row).findElement(By.tagName("a")).click();
        getDriver().waitUntilPageIsReloaded();
        return new AntiSpamLogEntryPage();
    }
}
