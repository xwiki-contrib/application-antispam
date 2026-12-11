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
 * Represents the page of the AntiSpam application scanning pages for spam.
 *
 * @version $Id$
 * @since 1.14
 */
public class AntiSpamScanPage extends ViewPage
{
    private static final By FORM = By.id("scan");

    /**
     * @return the scan page
     */
    public static AntiSpamScanPage gotoPage()
    {
        getUtil().gotoPage("AntiSpam", "Scan");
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
        WebElement form = getDriver().findElement(FORM);
        form.findElement(By.cssSelector("input[name='scope'][value='changes']")).click();
        WebElement daysInput = form.findElement(By.name("days"));
        daysInput.clear();
        daysInput.sendKeys(String.valueOf(days));
        getDriver().addPageNotYetReloadedMarker();
        form.findElement(By.name("scan")).click();
        getDriver().waitUntilPageIsReloaded();
        // The form is displayed again once the scan is finished.
        getDriver().waitUntilCondition(driver -> {
            if (getDriver().findElementsWithoutWaiting(FORM).isEmpty()) {
                getUtil().gotoPage("AntiSpam", "Scan");
                return false;
            }
            return true;
        });
        return new AntiSpamScanPage();
    }
}
