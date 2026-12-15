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
import org.openqa.selenium.WebElement;
import org.xwiki.test.ui.po.ViewPage;

/**
 * Represents the tab of the AntiSpam home page searching for spam by keywords.
 *
 * @version $Id$
 * @since 1.14.0
 */
public class AntiSpamFindSpamTab extends ViewPage
{
    private static final By FORM = By.id("antispamFindSpam");

    private static final By LAST_RUN = By.id("antispamFindLastRun");

    private static final String AUTHOR_CHECKBOX = "input[name='author'][value='%s']";

    private static final String EVENTS_CLASS = "antispam-author-events";

    /**
     * @return the tab of the AntiSpam home page searching for spam by keywords
     */
    public static AntiSpamFindSpamTab gotoPage()
    {
        getUtil().gotoPage("AntiSpam", "WebHome", "view", "findTab=keywords");
        return new AntiSpamFindSpamTab();
    }

    /**
     * Search the pages modified during the last days that match keywords, and wait for the end of the search.
     *
     * @param keywords the keywords to search, {@code null} to search the spam keywords
     * @param days the number of days
     * @return the tab, once the search is finished
     */
    public AntiSpamFindSpamTab findSpam(String keywords, int days)
    {
        WebElement form = getDriver().findElement(FORM);
        if (keywords != null) {
            form.findElement(By.name("keywords")).sendKeys(keywords);
        }
        form.findElement(By.cssSelector("input[name='scope'][value='changes']")).click();
        WebElement daysInput = form.findElement(By.name("days"));
        daysInput.clear();
        daysInput.sendKeys(String.valueOf(days));
        getDriver().addPageNotYetReloadedMarker();
        form.findElement(By.name("findSpam")).click();
        getDriver().waitUntilPageIsReloaded();
        // The form is displayed again once the search is finished, with its result once the job status is stored.
        getDriver().waitUntilCondition(driver -> {
            if (getDriver().findElementsWithoutWaiting(FORM).isEmpty()
                || getDriver().findElementsWithoutWaiting(LAST_RUN).isEmpty())
            {
                gotoPage();
                return false;
            }
            return true;
        });
        return new AntiSpamFindSpamTab();
    }

    /**
     * @return the authors of the pages found, with their badges (e.g. "xwiki:XWiki.Admin Protected"), without their
     *         number of events
     */
    public List<String> getAuthors()
    {
        return getDriver().findElementsWithoutWaiting(By.cssSelector(".antispam-author")).stream()
            .map(author -> {
                String text = author.getText();
                List<WebElement> events = author.findElements(By.className(EVENTS_CLASS));
                String eventCount = events.isEmpty() ? "" : events.get(0).getText();
                return text.endsWith(eventCount) ? text.substring(0, text.length() - eventCount.length()).trim()
                    : text;
            }).toList();
    }

    /**
     * @param author the serialized reference of an author
     * @return the number of events of the author, as displayed (e.g. "3 events")
     */
    public String getEventCount(String author)
    {
        return getAuthorMatches(author).findElement(By.className(EVENTS_CLASS)).getText();
    }

    /**
     * @param author the serialized reference of an author
     * @return {@code true} if the author is selected to be deleted
     */
    public boolean isSelected(String author)
    {
        return getDriver().findElementWithoutWaiting(By.cssSelector(String.format(AUTHOR_CHECKBOX, author)))
            .isSelected();
    }

    /**
     * @param author the serialized reference of an author
     * @return the pages of the author that the search found
     */
    public List<String> getPages(String author)
    {
        return getAuthorMatches(author).findElements(By.cssSelector(":scope > ul > li > a")).stream()
            .map(WebElement::getText).toList();
    }

    /**
     * @param author the serialized reference of an author
     * @return {@code true} if the author can be selected to be deleted, {@code false} if it's protected
     */
    public boolean canDelete(String author)
    {
        return getDriver().findElementWithoutWaiting(By.cssSelector(String.format(AUTHOR_CHECKBOX, author)))
            .isEnabled();
    }

    /**
     * Select only the passed authors and ask to delete them.
     *
     * @param authors the serialized references of the authors to delete
     * @return the page listing what will be deleted, to confirm the deletion
     */
    public AntiSpamDeleteAuthorsPage deleteAuthors(String... authors)
    {
        WebElement form = getDriver().findElementWithoutWaiting(By.id("antispamKeywordMatches"));
        List<String> selectedAuthors = List.of(authors);
        for (WebElement checkbox : form.findElements(By.cssSelector("input[name='author']:enabled"))) {
            if (checkbox.isSelected() != selectedAuthors.contains(checkbox.getAttribute("value"))) {
                checkbox.click();
            }
        }
        getDriver().addPageNotYetReloadedMarker();
        form.findElement(By.cssSelector("input[type='submit']")).click();
        getDriver().waitUntilPageIsReloaded();
        return new AntiSpamDeleteAuthorsPage();
    }

    private WebElement getAuthorMatches(String author)
    {
        return getDriver().findElementWithoutWaiting(By.xpath("//div[contains(@class, 'antispam-author-matches')]"
            + "[.//input[@name = 'author' and @value = '" + author + "']]"));
    }
}
