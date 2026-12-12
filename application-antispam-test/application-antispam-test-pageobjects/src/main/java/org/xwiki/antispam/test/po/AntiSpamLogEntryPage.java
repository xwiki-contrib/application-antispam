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

import org.openqa.selenium.By;
import org.openqa.selenium.WebElement;
import org.xwiki.test.ui.po.ViewPage;

/**
 * Represents the page of an entry of the spam log, displayed by the {@code AntiSpam.LogEntrySheet} page.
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
     * @return the entry page, once the review is saved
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
     * @param property the label of a property of the entry (e.g. "Status")
     * @return the displayed value of the property
     */
    public String getValue(String property)
    {
        return getDriver().findElement(By.xpath("//dt[normalize-space(.)='" + property
            + "']/following-sibling::dd[1]")).getText();
    }
}
