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
 * Represents the tab of the AntiSpam home page scanning pages for spam and testing spam keywords.
 *
 * @version $Id$
 * @since 1.14
 */
public class AntiSpamScanPage extends ViewPage
{
    private static final By FORM = By.id("scan");

    private static final By RESULT = By.id("scanResult");

    /**
     * @return the scan tab of the AntiSpam home page
     */
    public static AntiSpamScanPage gotoPage()
    {
        getUtil().gotoPage("AntiSpam", "WebHome", "view", "findTab=scan");
        return new AntiSpamScanPage();
    }

    /**
     * Scan the pages modified during the last days, and wait for the scan to finish.
     *
     * @param days the number of days
     * @return the scan page, once the scan is finished
     */
    public AntiSpamScanPage scanRecentChanges(int days)
    {
        return submit(days, null);
    }

    /**
     * List the pages modified during the last days that match spam keywords, and wait for the end of the listing.
     *
     * @param keywords the spam keywords to test
     * @param days the number of days
     * @return the scan page, once the listing is finished
     */
    public AntiSpamScanPage testKeywords(String keywords, int days)
    {
        return submit(days, keywords);
    }

    /**
     * @return the messages of the last scan (e.g. the pages matching the keywords tested)
     */
    public List<String> getLastScanMessages()
    {
        return getDriver().findElement(RESULT).findElements(By.tagName("li")).stream().map(WebElement::getText)
            .collect(Collectors.toList());
    }

    private AntiSpamScanPage submit(int days, String keywords)
    {
        WebElement form = getDriver().findElement(FORM);
        form.findElement(By.cssSelector("input[name='scope'][value='changes']")).click();
        WebElement daysInput = form.findElement(By.name("days"));
        daysInput.clear();
        daysInput.sendKeys(String.valueOf(days));
        if (keywords != null) {
            form.findElement(By.name("keywords")).sendKeys(keywords);
        }
        getDriver().addPageNotYetReloadedMarker();
        form.findElement(By.name(keywords == null ? "scan" : "testKeywords")).click();
        getDriver().waitUntilPageIsReloaded();
        // The form is displayed again once the job is finished, with the result of the job once it's stored.
        getDriver().waitUntilCondition(driver -> {
            if (getDriver().findElementsWithoutWaiting(FORM).isEmpty()
                || getDriver().findElementsWithoutWaiting(RESULT).isEmpty())
            {
                getUtil().gotoPage("AntiSpam", "WebHome", "view", "findTab=scan");
                return false;
            }
            return true;
        });
        return new AntiSpamScanPage();
    }
}
