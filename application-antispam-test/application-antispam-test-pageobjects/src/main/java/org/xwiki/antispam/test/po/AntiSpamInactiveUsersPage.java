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
import java.util.List;

import org.openqa.selenium.By;
import org.openqa.selenium.WebElement;
import org.openqa.selenium.support.FindBy;
import org.xwiki.model.reference.LocalDocumentReference;
import org.xwiki.test.ui.po.ViewPage;

/**
 * Represents the {@code AntiSpam.Code.CleanInactiveUsers} page.
 *
 * @version $Id$
 */
public class AntiSpamInactiveUsersPage extends ViewPage
{
    @FindBy(xpath = "//input[@name = 'deleteInactiveUsers']")
    private WebElement deleteSelectedUsersSubmit;

    @FindBy(xpath = "//input[@name = 'confirmDelete']")
    private WebElement confirmDeleteSubmit;

    public static AntiSpamInactiveUsersPage gotoPage()
    {
        getUtil().gotoPage(new LocalDocumentReference(List.of("AntiSpam", "Code"), "CleanInactiveUsers"));
        return new AntiSpamInactiveUsersPage();
    }

    /**
     * @return the inactive users listed, which can be selected for deletion
     */
    public List<String> getInactiveUsers()
    {
        return getTexts(By.cssSelector("#inactiveUsersList li label"));
    }

    /**
     * @param user the inactive user to keep, e.g. {@code xwiki:XWiki.jdoe}
     */
    public void unselectUser(String user)
    {
        for (WebElement item : getDriver().findElements(By.cssSelector("#inactiveUsersList li"))) {
            if (user.equals(item.findElement(By.tagName("label")).getText())) {
                WebElement checkbox = item.findElement(By.cssSelector("input[type='checkbox']"));
                if (checkbox.isSelected()) {
                    checkbox.click();
                }
            }
        }
    }

    /**
     * @return the message displaying the result of the last deletion, or an error, {@code null} if there's none
     */
    public String getMessage()
    {
        List<String> messages = getTexts(By.cssSelector(".box.successmessage, .box.errormessage, .box.warningmessage"));
        return messages.isEmpty() ? null : messages.get(0);
    }

    /**
     * @return {@code true} if the page says that there's no inactive user
     */
    public boolean hasNoInactiveUser()
    {
        return getDriver().hasElementWithoutWaiting(By.id("noInactiveUser"));
    }

    /**
     * Ask to delete the selected users, which lists them for a confirmation.
     *
     * @return the page asking for the confirmation
     */
    public AntiSpamInactiveUsersPage deleteSelectedUsers()
    {
        this.deleteSelectedUsersSubmit.click();
        AntiSpamInactiveUsersPage page = new AntiSpamInactiveUsersPage();
        getDriver().waitUntilElementIsVisible(By.id("inactiveUsersToDelete"));
        return page;
    }

    /**
     * @return the users to delete, listed for a confirmation
     */
    public List<String> getUsersToDelete()
    {
        return getTexts(By.cssSelector("#inactiveUsersToDelete li"));
    }

    /**
     * Confirm the deletion of the selected users, and wait for it to be done.
     *
     * @return the page once the users have been deleted
     */
    public AntiSpamInactiveUsersPage confirmDelete()
    {
        this.confirmDeleteSubmit.click();
        // The page displays the progress of the deletion while it runs, then its result and the inactive users left:
        // reload it until the deletion is done.
        getDriver().waitUntilCondition(driver -> {
            if (!driver.findElements(By.id("inactiveUsersJob")).isEmpty()) {
                driver.navigate().refresh();
                return false;
            }
            return !driver.findElements(By.id("inactiveUsersList")).isEmpty()
                || !driver.findElements(By.id("noInactiveUser")).isEmpty();
        }, 60);
        return new AntiSpamInactiveUsersPage();
    }

    private List<String> getTexts(By by)
    {
        List<String> texts = new ArrayList<>();
        for (WebElement element : getDriver().findElements(by)) {
            texts.add(element.getText());
        }
        return texts;
    }
}
