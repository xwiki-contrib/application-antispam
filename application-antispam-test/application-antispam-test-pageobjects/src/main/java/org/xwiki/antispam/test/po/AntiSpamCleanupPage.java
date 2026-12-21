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
import org.xwiki.model.reference.LocalDocumentReference;
import org.xwiki.test.ui.po.ViewPage;

/**
 * Represents the page of the AntiSpam application deleting the users disabled as spammers and the inactive users.
 *
 * @version $Id$
 * @since 1.14.0
 */
public class AntiSpamCleanupPage extends ViewPage
{
    private static final By FORM = By.id("cleanup");

    private static final By RESULT = By.id("cleanupResult");

    private static final By CONFIRMATION_FORM = By.id("cleanupConfirmationForm");

    /**
     * @return the cleanup page
     */
    public static AntiSpamCleanupPage gotoPage()
    {
        getUtil().gotoPage(new LocalDocumentReference(List.of("AntiSpam", "Code"), "Cleanup"));
        return new AntiSpamCleanupPage();
    }

    /**
     * Start the cleanup, confirming it, and wait for it to finish.
     *
     * @return the cleanup page, once the cleanup is finished
     */
    public AntiSpamCleanupPage cleanUpNow()
    {
        getDriver().addPageNotYetReloadedMarker();
        getDriver().findElement(FORM).findElement(By.name("cleanUp")).click();
        getDriver().waitUntilPageIsReloaded();
        // What the cleanup deletes is listed first, for confirmation.
        getDriver().addPageNotYetReloadedMarker();
        getDriver().findElement(CONFIRMATION_FORM).findElement(By.name("confirmCleanUp")).click();
        getDriver().waitUntilPageIsReloaded();
        // The form is displayed again once the job is finished, with the result of the job once it's stored.
        getDriver().waitUntilCondition(driver -> {
            if (getDriver().findElementsWithoutWaiting(FORM).isEmpty()
                || getDriver().findElementsWithoutWaiting(RESULT).isEmpty())
            {
                getUtil().gotoPage(new LocalDocumentReference(List.of("AntiSpam", "Code"), "Cleanup"));
                return false;
            }
            return true;
        });
        return new AntiSpamCleanupPage();
    }

    /**
     * @return the messages of the last cleanup (e.g. the users deleted)
     */
    public List<String> getLastCleanupMessages()
    {
        return getDriver().findElement(RESULT).findElements(By.tagName("li")).stream().map(WebElement::getText)
            .collect(Collectors.toList());
    }
}
