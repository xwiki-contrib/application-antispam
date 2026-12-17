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

import org.openqa.selenium.By;
import org.openqa.selenium.JavascriptExecutor;
import org.openqa.selenium.WebElement;
import org.openqa.selenium.interactions.Actions;
import org.openqa.selenium.support.FindBy;
import org.xwiki.livedata.test.po.LiveDataElement;
import org.xwiki.livedata.test.po.TableLayoutElement;
import org.xwiki.test.ui.po.ViewPage;

/**
 * Represents the Home page of the AntiSpam application.
 *
 * @version $Id$
 */
public class AntiSpamHomePage extends ViewPage
{
    private static final String PAGE_COLUMN = "Page";

    @FindBy(id = "antispamFindInactiveUsers")
    private WebElement findInactiveUsersLink;

    @FindBy(id = "antispamScanNow")
    private WebElement scanNowLink;

    @FindBy(id = "antispamCleanUpUsers")
    private WebElement cleanUpUsersLink;

    @FindBy(xpath = "//div[@id = 'xwikicontent']//a[text() = 'Spam Keywords']")
    private WebElement keywordsLink;

    @FindBy(xpath = "//div[@id = 'xwikicontent']//a[text() = 'Banned IP Addresses']")
    private WebElement bannedIPAddressesLink;

    @FindBy(xpath = "//div[@id = 'xwikicontent']//a[text() = 'Disabled Spam Users']")
    private WebElement disabledSpamUsersLink;

    public static AntiSpamHomePage gotoPage()
    {
        getUtil().gotoPage("AntiSpam", "WebHome");
        return new AntiSpamHomePage();
    }

    /**
     * @return the page scanning the pages for spam
     * @since 1.14.0
     */
    public AntiSpamScanPage clickScanNow()
    {
        scrollIntoView(this.scanNowLink);
        getDriver().addPageNotYetReloadedMarker();
        this.scanNowLink.click();
        getDriver().waitUntilPageIsReloaded();
        return new AntiSpamScanPage();
    }

    /**
     * @return the number of recent changes listed for review
     */
    public int getRecentChangesCount()
    {
        return getRecentChanges().getTableLayout().countRows();
    }

    /**
     * @return the pages of the recent changes listed for review, most recent first, each followed by its version
     *     (e.g. {@code xwiki:Space.Page (v1.1)})
     * @since 1.14.0
     */
    public List<String> getRecentChangePages()
    {
        return getRecentChanges().getTableLayout().getAllCells(PAGE_COLUMN).stream().map(WebElement::getText)
            .toList();
    }

    /**
     * Wait until the change of a page is listed, the changes being recorded in the background.
     *
     * @param page the page whose change is expected, as listed (e.g. {@code xwiki:Space.Page})
     * @return the home page, once the change is listed
     * @since 1.14.0
     */
    public AntiSpamHomePage waitUntilChangeListed(String page)
    {
        AntiSpamHomePage home = this;
        for (int i = 0; i < 10 && home.getRecentChangePages().stream().noneMatch(text -> text.startsWith(page + " "));
            i++)
        {
            getDriver().navigate().refresh();
            home = new AntiSpamHomePage();
        }
        return home;
    }

    /**
     * Delete the events of listed recent changes, so that they're no longer listed.
     *
     * @param rowNumbers the numbers of the rows of the changes to delete, starting at 1
     * @return the home page, once reloaded
     * @since 1.14.0
     */
    public AntiSpamHomePage deleteRecentChanges(int... rowNumbers)
    {
        TableLayoutElement table = getRecentChanges().getTableLayout();
        for (int rowNumber : rowNumbers) {
            table.getCell("Select", rowNumber).findElement(By.tagName("input")).click();
        }
        return submitEventsForm(By.cssSelector("input[type='submit'][name='deleteEvents']"));
    }

    /**
     * Mark a listed recent change and the older ones as reviewed.
     *
     * @param rowNumber the number of the row of the change, starting at 1
     * @return the home page, once reloaded
     * @since 1.14.0
     */
    public AntiSpamHomePage markReviewedUpTo(int rowNumber)
    {
        WebElement action =
            getRecentChanges().getTableLayout().getCell("Actions", rowNumber).findElement(By.tagName("a"));
        return submitEventsForm(action);
    }

    private LiveDataElement getRecentChanges()
    {
        return new LiveDataElement("antispamEventsTable");
    }

    /**
     * @return the text saying until when the recent changes have been reviewed
     */
    public String getReviewState()
    {
        return getDriver().findElementWithoutWaiting(By.id("reviewState")).getText();
    }

    /**
     * Mark all the listed recent changes as reviewed.
     *
     * @return the home page, once reloaded
     */
    public AntiSpamHomePage markAllAsReviewed()
    {
        return submitEventsForm(By.id("antispamMarkAllAsReviewed"));
    }

    /**
     * @param onlyNotReviewed {@code true} to only list the recent changes that haven't been reviewed yet
     * @return the home page, once reloaded with the filter applied
     */
    public AntiSpamHomePage setOnlyNotReviewed(boolean onlyNotReviewed)
    {
        return setFilter("onlyNotReviewed", onlyNotReviewed);
    }

    /**
     * @param hideKnownUsers {@code true} to hide the recent changes of the known users (e.g. the administrators)
     * @return the home page, once reloaded with the filter applied
     * @since 1.16.0
     */
    public AntiSpamHomePage setHideKnownUsers(boolean hideKnownUsers)
    {
        return setFilter("filterKnownUsers", hideKnownUsers);
    }

    private AntiSpamHomePage setFilter(String id, boolean checked)
    {
        WebElement checkbox = getDriver().findElementWithoutWaiting(By.id(id));
        if (checkbox.isSelected() == checked) {
            return this;
        }
        // The filters are applied as soon as they are changed.
        return submitEventsForm(checkbox);
    }

    private AntiSpamHomePage submitEventsForm(By button)
    {
        return submitEventsForm(getDriver().findElementWithoutWaiting(button));
    }

    private AntiSpamHomePage submitEventsForm(WebElement element)
    {
        scrollIntoView(element);
        getDriver().addPageNotYetReloadedMarker();
        element.click();
        getDriver().waitUntilPageIsReloaded();
        return new AntiSpamHomePage();
    }

    /**
     * @return the page deleting the users disabled as spammers
     * @since 1.14.0
     */
    public AntiSpamCleanupPage clickCleanUpUsers()
    {
        scrollIntoView(this.cleanUpUsersLink);
        getDriver().addPageNotYetReloadedMarker();
        this.cleanUpUsersLink.click();
        getDriver().waitUntilPageIsReloaded();
        return new AntiSpamCleanupPage();
    }

    public ViewPage clickSpamKeywords()
    {
        return clickAndWait(this.keywordsLink);
    }

    public ViewPage clickBannedIPAddresses()
    {
        return clickAndWait(this.bannedIPAddressesLink);
    }

    public ViewPage clickDisabledSpamUsers()
    {
        return clickAndWait(this.disabledSpamUsersLink);
    }

    private ViewPage clickAndWait(WebElement element)
    {
        // TODO: Override the default timeout because by default it's 10seconds and we click on links that lead to pages
        // containing the {{code}} macro which initialize jython on the first load and that init can take more than
        // 10 seconds. Without this override, the waitUntilPageIsReloaded() would fail.
        // Note that we set a large timeout (hence the * 10) because we noticed sometimes large delays locally when
        // testing inside docker containers (got up to 50s of delays once).
        int timeout = getDriver().getTimeout();
        getDriver().setTimeout(timeout * 10);
        try {
            // TODO: Seems that sel3's click() doesn't wait anymore.
            // This seems related to https://github.com/mozilla/geckodriver/issues/1026 but here we're not clicking
            // the submit of a form.
            getDriver().addPageNotYetReloadedMarker();
            element.click();
            getDriver().waitUntilPageIsReloaded();
            return new ViewPage();
        } finally {
            getDriver().setTimeout(timeout);
        }
    }

    public AntiSpamInactiveUsersPage clickFindInactiveUsers()
    {
        this.findInactiveUsersLink.click();
        return new AntiSpamInactiveUsersPage();
    }

    private void scrollIntoView(WebElement element)
    {
        if (!isVisibleInViewport(element)) {
            Actions actions = new Actions(getDriver());
            actions.moveToElement(element).build().perform();
        }
    }

    private boolean isVisibleInViewport(WebElement element)
    {
        // See https://stackoverflow.com/questions/60562711/selenium-scroll-into-view-doesnt-work-when-element-is-already-into-view
        return (Boolean)((JavascriptExecutor) getDriver()).executeScript(
            "var elem = arguments[0],                 "
                + "  box = elem.getBoundingClientRect(),    "
                + "  cx = box.left + box.width / 2,         "
                + "  cy = box.top + box.height / 2,         "
                + "  e = document.elementFromPoint(cx, cy); "
                + "for (; e; e = e.parentElement) {         "
                + "  if (e === elem)                        "
                + "    return true;                         "
                + "}                                        "
                + "return false;                            "
            , element);
    }
}
