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
import org.xwiki.livedata.test.po.LiveDataElement;
import org.xwiki.test.ui.po.ViewPage;

/**
 * Represents the tab of the AntiSpam home page listing the changes of a user.
 *
 * @version $Id$
 * @since 1.14.0
 */
public class AntiSpamUserChangesTab extends ViewPage
{
    /**
     * @param user the reference of the user, e.g. {@code XWiki.jdoe}
     * @return the tab of the AntiSpam home page listing the changes of the user
     */
    public static AntiSpamUserChangesTab gotoPage(String user)
    {
        getUtil().gotoPage("AntiSpam", "WebHome", "view", "findTab=user&user=" + getUtil().escapeURL(user));
        return new AntiSpamUserChangesTab();
    }

    /**
     * @return the pages whose last change is the user's
     */
    public List<String> getPagesChangedLast()
    {
        return getLinks("antispamUserCleanablePages");
    }

    /**
     * @return the pages changed by someone else after the user
     */
    public List<String> getPagesChangedAfterwards()
    {
        return getLinks("antispamUserPagesChangedAfterwards");
    }

    /**
     * @return the number of events of the user
     */
    public int getEventCount()
    {
        LiveDataElement events = new LiveDataElement("antispamUserEvents");
        return events.getTableLayout().countRows();
    }

    /**
     * @return {@code true} if the user can be deleted, {@code false} if it's protected
     */
    public boolean canDelete()
    {
        return getDriver().hasElementWithoutWaiting(By.id("antispamDeleteUser"));
    }

    /**
     * @return the page listing what will be deleted, to confirm the deletion of the user
     */
    public AntiSpamDeleteAuthorsPage deleteUser()
    {
        getDriver().addPageNotYetReloadedMarker();
        getDriver().findElementWithoutWaiting(By.cssSelector("#antispamDeleteUser input[type='submit']")).click();
        getDriver().waitUntilPageIsReloaded();
        return new AntiSpamDeleteAuthorsPage();
    }

    private List<String> getLinks(String listId)
    {
        return getDriver().findElementsWithoutWaiting(By.cssSelector("#" + listId + " a")).stream()
            .map(WebElement::getText).toList();
    }
}
