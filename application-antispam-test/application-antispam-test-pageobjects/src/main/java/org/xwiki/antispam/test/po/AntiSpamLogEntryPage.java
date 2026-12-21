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

import java.util.List;
import java.util.stream.Collectors;

import org.openqa.selenium.By;
import org.openqa.selenium.WebElement;
import org.xwiki.test.ui.po.ViewPage;

/**
 * Represents the page of an entry of the spam log, displayed by the {@code AntiSpam.Code.LogEntrySheet} page.
 *
 * @version $Id$
 */
public class AntiSpamLogEntryPage extends ViewPage
{
    /**
     * The possible review outcomes.
     */
    public enum ReviewStatus
    {
        /**
         * Confirmed spam, handled.
         */
        SPAM,

        /**
         * Not spam.
         */
        NOT_SPAM,

        /**
         * Still to review.
         */
        TO_REVIEW
    }

    /**
     * @param status the outcome of the review
     * @param note a note about the review
     * @return the entry page, once the review is saved (use {@link #confirmSpam(String)} when the author can be
     *         deleted, which needs a confirmation)
     */
    public AntiSpamLogEntryPage review(ReviewStatus status, String note)
    {
        WebElement form = getDriver().findElement(By.id("spamLogEntryReview"));
        form.findElement(By.cssSelector("input[name='status'][value='" + status.name().toLowerCase() + "']")).click();
        WebElement noteInput = form.findElement(By.name("note"));
        noteInput.clear();
        noteInput.sendKeys(note);
        form.findElement(By.name("review")).click();
        getDriver().waitUntilElementIsVisible(By.cssSelector(".box.successmessage"));
        return new AntiSpamLogEntryPage();
    }

    /**
     * Start confirming that the entry is spam, when its author can be deleted: nothing is done until the deletion of
     * the author and their changes is confirmed.
     *
     * @param note a note about the review
     * @return the entry page, listing what the confirmation deletes
     */
    public AntiSpamLogEntryPage confirmSpam(String note)
    {
        WebElement form = getDriver().findElement(By.id("spamLogEntryReview"));
        form.findElement(By.cssSelector("input[name='status'][value='spam']")).click();
        WebElement noteInput = form.findElement(By.name("note"));
        noteInput.clear();
        noteInput.sendKeys(note);
        form.findElement(By.name("review")).click();
        getDriver().waitUntilElementIsVisible(By.id("spamLogEntryPurge"));
        return new AntiSpamLogEntryPage();
    }

    /**
     * @return the author that confirming the spam deletes, as listed before the confirmation
     * @since 1.17.0
     */
    public String getAuthorToDelete()
    {
        return getDriver().findElement(By.cssSelector("#spamLogEntryPurge .antispam-author-to-delete h2")).getText();
    }

    /**
     * @return the pages that confirming the spam deletes, since they only hold changes of its author
     * @since 1.17.0
     */
    public List<String> getPagesToDelete()
    {
        return getTexts("#spamLogEntryPurge .antispam-deleted-pages a");
    }

    /**
     * @return the pages that confirming the spam reverts to their version before the changes of its author
     * @since 1.17.0
     */
    public List<String> getPagesToRevert()
    {
        return getTexts("#spamLogEntryPurge .antispam-reverted-pages a");
    }

    private List<String> getTexts(String selector)
    {
        return getDriver().findElements(By.cssSelector(selector)).stream().map(WebElement::getText)
            .collect(Collectors.toList());
    }

    /**
     * Confirm the spam, deleting its author with their changes, their profile history and their events.
     *
     * @return the entry page, once the review is saved
     */
    public AntiSpamLogEntryPage confirmDeletion()
    {
        getDriver().findElement(By.cssSelector("#spamLogEntryPurge input[name='confirmPurge']")).click();
        getDriver().waitUntilElementIsVisible(By.cssSelector(".box.successmessage"));
        return new AntiSpamLogEntryPage();
    }

    /**
     * @param property the label of a property of the entry (e.g. "Status")
     * @return the displayed value of the property
     */
    public String getValue(String property)
    {
        return getDriver().findElement(By.xpath("//dt[normalize-space(.)='" + property
            + "']/following-sibling::dd[1]")).getText();
    }
}
