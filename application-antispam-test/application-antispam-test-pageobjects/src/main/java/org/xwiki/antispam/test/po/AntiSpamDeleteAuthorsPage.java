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
import java.util.concurrent.TimeUnit;

import org.openqa.selenium.By;
import org.openqa.selenium.WebElement;
import org.xwiki.test.ui.po.ViewPage;

/**
 * Represents the page deleting the authors of spam: it lists what will be deleted, then displays the deletion.
 *
 * @version $Id$
 * @since 1.14.0
 */
public class AntiSpamDeleteAuthorsPage extends ViewPage
{
    private static final By RESULT = By.id("antispamDeleteResult");

    /**
     * @return the authors to delete
     */
    public List<String> getAuthorsToDelete()
    {
        return getTexts(".antispam-author-to-delete h2");
    }

    /**
     * @return the protected authors, which won't be deleted
     */
    public List<String> getProtectedAuthors()
    {
        return getTexts("#antispamProtectedAuthors li");
    }

    /**
     * @return the pages whose changes will be reverted, or that will be deleted
     */
    public List<String> getCleanablePages()
    {
        return getTexts(".antispam-cleanable-pages a");
    }

    /**
     * @return the pages that will be deleted, since they only hold changes of the authors to delete
     * @since 1.16.0
     */
    public List<String> getDeletedPages()
    {
        return getTexts(".antispam-deleted-pages a");
    }

    /**
     * @return the pages that will be reverted to their version before the changes of the authors to delete
     * @since 1.16.0
     */
    public List<String> getRevertedPages()
    {
        return getTexts(".antispam-reverted-pages a");
    }

    /**
     * @return the pages changed by someone else afterwards, to clean by hand
     */
    public List<String> getPagesToCleanByHand()
    {
        return getTexts(".antispam-pages-to-clean-by-hand a");
    }

    /**
     * Confirm the deletion and wait for it to finish.
     *
     * @return the page, displaying the result of the deletion
     */
    public AntiSpamDeleteAuthorsPage confirm()
    {
        getDriver().addPageNotYetReloadedMarker();
        getDriver().findElementWithoutWaiting(By.cssSelector("#antispamDeleteAuthors input[name='confirm']")).click();
        getDriver().waitUntilPageIsReloaded();
        // The page is reloaded once the deletion is done, which can take time.
        int timeout = getDriver().getTimeout();
        getDriver().setTimeout((int) TimeUnit.MINUTES.toSeconds(2));
        try {
            getDriver().waitUntilElementIsVisible(RESULT);
        } finally {
            getDriver().setTimeout(timeout);
        }
        return new AntiSpamDeleteAuthorsPage();
    }

    /**
     * @return the messages of the deletion
     */
    public List<String> getResultMessages()
    {
        return getTexts("#antispamDeleteResult li");
    }

    private List<String> getTexts(String selector)
    {
        return getDriver().findElementsWithoutWaiting(By.cssSelector(selector)).stream().map(WebElement::getText)
            .toList();
    }
}
