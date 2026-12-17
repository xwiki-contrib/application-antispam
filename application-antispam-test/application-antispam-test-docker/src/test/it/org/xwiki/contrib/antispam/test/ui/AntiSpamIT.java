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
package org.xwiki.contrib.antispam.test.ui;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import org.apache.commons.lang3.StringUtils;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.openqa.selenium.By;
import org.xwiki.administration.test.po.AdministrationPage;
import org.xwiki.antispam.test.po.AccessDeniedPage;
import org.xwiki.antispam.test.po.AntiSpamAdministrationSectionPage;
import org.xwiki.antispam.test.po.AntiSpamDeleteAuthorsPage;
import org.xwiki.antispam.test.po.AntiSpamFindSpamTab;
import org.xwiki.antispam.test.po.AntiSpamHomePage;
import org.xwiki.antispam.test.po.AntiSpamInactiveUsersPage;
import org.xwiki.antispam.test.po.AntiSpamLogEntryPage;
import org.xwiki.antispam.test.po.AntiSpamLogPage;
import org.xwiki.antispam.test.po.AntiSpamScanPage;
import org.xwiki.antispam.test.po.AntiSpamUserChangesTab;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.LocalDocumentReference;
import org.xwiki.model.reference.ObjectReference;
import org.xwiki.model.reference.SpaceReference;
import org.xwiki.panels.test.po.ApplicationsPanel;
import org.xwiki.rest.model.jaxb.Page;
import org.xwiki.rest.model.jaxb.Property;
import org.xwiki.test.docker.junit5.TestReference;
import org.xwiki.test.docker.junit5.UITest;
import org.xwiki.test.ui.TestUtils;
import org.xwiki.test.ui.XWikiWebDriver;
import org.xwiki.test.ui.po.ViewPage;
import org.xwiki.test.ui.po.editor.WikiEditPage;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verify the overall AntiSpam features.
 *
 * @version $Id$
 */
@UITest(
    properties = {
        // The functional tests deny Programming Right to wiki content by default, but the AntiSpam pages need it
        // since the AntiSpam script service requires it, and so does the page this test uses to make a user inactive.
        "xwikiPropertiesAdditionalProperties=test.prchecker.excludePattern=.*:AntiSpam\\..*|.*:.*AntiSpamIT\\..*"
    },
    extraJARs = {
        // The Solr store is not ready yet to be installed as an extension, so we need to add it to WEB-INF/lib
        // manually. See https://jira.xwiki.org/browse/XWIKI-21594
        "org.xwiki.platform:xwiki-platform-eventstream-store-solr",
        // Because of https://jira.xwiki.org/browse/XWIKI-17972 we need to install the jython jar manually in
        // WEB-INF/lib.
        //"org.python:jython-slim:2.7.3"
    },
    resolveExtraJARs = true
)
class AntiSpamIT
{
    private static final String SPAM_MESSAGE =
        "Your change looks like spam and hasn't been saved. If this is a mistake, please contact an administrator.";

    private static final String USER_CLASS = "XWiki.XWikiUsers";

    private static final List<String> CODE_SPACE = List.of("AntiSpam", "Code");

    private static final LocalDocumentReference IP_ADDRESSES = new LocalDocumentReference(CODE_SPACE, "IPAddresses");

    private static final LocalDocumentReference DISABLED_USERS =
        new LocalDocumentReference(CODE_SPACE, "DisabledUsers");

    private static final LocalDocumentReference OLD_LOGS = new LocalDocumentReference(CODE_SPACE, "Logs");

    @Test
    @Order(1)
    void verifyHomePageFeatures(TestUtils setup, TestReference testReference, XWikiWebDriver driver) throws Exception
    {
        setup.loginAsSuperAdmin();

        // Make sure that spam checking is active
        AdministrationPage administrationPage = AdministrationPage.gotoPage();
        administrationPage.clickSection("Other", "AntiSpam");
        AntiSpamAdministrationSectionPage asasp = new AntiSpamAdministrationSectionPage();
        // Every field has a hint.
        List<String> hints = asasp.getHints();
        assertEquals(9, hints.size(), hints.toString());
        assertTrue(hints.get(0).startsWith("Checks every saved page for spam keywords"), hints.get(0));
        asasp.setSpamCheckingActive(true);
        asasp.clickSave();

        // Verify that we can navigate to the AntiSpam app when the user is superadmin
        ApplicationsPanel applicationPanel = ApplicationsPanel.gotoPage();
        applicationPanel.clickApplication("AntiSpam");
        AntiSpamHomePage home = new AntiSpamHomePage();

        // Modify the Keywords file to add the spam keyword that we're going to test.
        // We also test that we can navigate to that page from the AntiSpam home page and that its parent is set ok
        ViewPage vp = home.clickSpamKeywords();
        // Note: we test a regex to verify that regexes work
        WikiEditPage wep = vp.editWiki();
        wep.setContent("hotlin.*");
        vp = wep.clickSaveAndView();
        // Click the breadcrumbs to go back to the home page
        vp.clickBreadcrumbLink("AntiSpam");

        // Test that we can navigate to the IPAddresses page from the AntiSpam home page and that its parent is set ok.
        // Note: since we delete this page later in the test, make sure it exists so that we can execute this test
        // several times in a row
        setup.createPage(IP_ADDRESSES, "", "");
        home = AntiSpamHomePage.gotoPage();
        vp = home.clickBannedIPAddresses();
        // Click the breadcrumbs to go back to the home page
        vp.clickBreadcrumbLink("AntiSpam");
        home = new AntiSpamHomePage();

        // Make sure that the Disabled Users page is empty
        // We also test that we can navigate to that page from the AntiSpam home page and that its parent is set ok
        vp = home.clickDisabledSpamUsers();
        wep = vp.editWiki();
        wep.setContent("");
        vp = wep.clickSaveAndView();
        // Click the breadcrumbs to go back to the home page
        vp.clickBreadcrumbLink("AntiSpam");

        // Try creating spam pages (we should not be able to do that!) as the spam user

        // Delete page that will be created by the spam user below, using the superadmin creds (the spam user doesn't
        // have permissions to delete pages)
        SpaceReference baseReference = testReference.getLastSpaceReference();
        DocumentReference spamInContentReference = new DocumentReference("spam-in-content", baseReference);
        setup.deletePage(spamInContentReference);

        // Create a spam user and log in
        setup.deletePage("XWiki", "spamuser");
        setup.createUserAndLogin("spamuser", "password");

        // Verify that normal users can't access the AntiSpam app.
        applicationPanel = ApplicationsPanel.gotoPage();
        assertFalse(applicationPanel.containsApplication("AntiSpam"), 
            "Applications Panel shouldn't show the AntiSpam entry for non admin users");
        // Verify that if we try to navigate we're redirected to the login action
        setup.gotoPage("AntiSpam", "WebHome");
        assertEquals("You are not allowed to view this page or perform this action.",
            new AccessDeniedPage().getMessage());

        // Create a page with some spam in its content (we put the spam content in a multiline to verify multiline
        // checking works)
        setup.createPage(spamInContentReference, "line1\ngreat hotline\nline2", "not spam");
        assertTrue(vp.getErrorContent().contains(SPAM_MESSAGE), "Got: [" + vp.getErrorContent() + "]");

        // Verify that the user is disabled (navigate to a page and verify it cannot be viewed)
        setup.gotoPage("Whatever", "whatever");
        assertTrue(driver.findElementWithoutWaiting(By.className("xwikimessage")).getText().contains(
            "Your account has been disabled"));

        // Verify that the IP address has been logged
        setup.loginAsSuperAdmin();
        vp = setup.gotoPage(IP_ADDRESSES);
        assertTrue(StringUtils.isNotEmpty(vp.getContent()));

        // Delete the IP page for the next test as otherwise the spam checker would not even check the content!
        setup.deletePage(IP_ADDRESSES);

        // Try again creating a page with spam but this time with the superadmin user, to verify the error message
        // raised and also to verify that the IP Addresses page has not been created.
        setup.createPage(spamInContentReference, "line1\ngreat hotline\nline2", "not spam");
        // The text around the keyword is displayed as written, without the XML of the serialized page.
        assertTrue(vp.getErrorContent().contains("The update of [" + spamInContentReference + "] by user "
            + "[xwiki:XWiki.superadmin] has been cancelled since it contains spam. Found spam: "
            + "[[hotline = [...line1 great hotline line2...]]"),
            "Got: [" + vp.getErrorContent() + "]");
        assertFalse(setup.pageExists(CODE_SPACE, "IPAddresses"));

        // Delete page that will be created by the spam user below, using the superadmin creds (the spam user doesn't
        // have permissions to delete pages)
        DocumentReference spamInTitleReference = new DocumentReference("spam-in-title", baseReference);
        setup.deletePage(spamInTitleReference);

        // Re-create the user to continue with the test
        setup.deletePage("XWiki", "spamuser");
        setup.createUserAndLogin("spamuser", "password");

        // Create a page with some spam in its title
        setup.createPage(spamInTitleReference, "not spam", "call hotline now!");
        assertTrue(vp.getErrorContent().contains(SPAM_MESSAGE), "Got: [" + vp.getErrorContent() + "]");

        // Verify that the user is disabled (navigate to a page and verify it cannot be viewed)
        setup.gotoPage("Whatever", "whatever");
        assertTrue(driver.findElementWithoutWaiting(By.className("xwikimessage")).getText().contains(
            "Your account has been disabled"));

        // Verify that the IP address has been logged
        setup.loginAsSuperAdmin();
        vp = setup.gotoPage(IP_ADDRESSES);
        assertTrue(StringUtils.isNotEmpty(vp.getContent()));

        // Delete the IP page for the next test as otherwise the spam checker would not even check the content!
        setup.deletePage(IP_ADDRESSES);

        // Delete page that will be created by the spam user below, using the superadmin creds (the spam user doesn't
        // have permissions to delete pages)
        DocumentReference spamHotlineReference = new DocumentReference("spam-hotline", baseReference);
        setup.deletePage(spamHotlineReference);

        // Re-create the user to continue with the test
        setup.deletePage("XWiki", "spamuser");
        setup.createUserAndLogin("spamuser", "password");

        // Create a page with some spam in the page name
        setup.createPage(spamHotlineReference, "not spam", "not spam");
        assertTrue(vp.getErrorContent().contains(SPAM_MESSAGE), "Got: [" + vp.getErrorContent() + "]");

        // Verify that the user is disabled (navigate to a page and verify it cannot be viewed)
        setup.gotoPage("Whatever", "whatever");
        assertTrue(driver.findElementWithoutWaiting(By.className("xwikimessage")).getText().contains(
            "Your account has been disabled"));

        // Verify that the IP address has been logged
        setup.loginAsSuperAdmin();
        vp = setup.gotoPage(IP_ADDRESSES);
        assertTrue(StringUtils.isNotEmpty(vp.getContent()));

        // Delete the IP page for the next test as otherwise the spam checker would not even check the content!
        setup.deletePage(IP_ADDRESSES);

        // Delete page that will be created by the spam user below, using the superadmin creds (the spam user doesn't
        // have permissions to delete pages)
        DocumentReference spamXObjectReference = new DocumentReference("spam-xobject", baseReference);
        setup.deletePage(spamXObjectReference);

        // Re-create the user to continue with the test
        setup.deletePage("XWiki", "spamuser");
        setup.createUserAndLogin("spamuser", "password");

        // Create a page with some spam in a comment xobject
        setup.createPage(spamXObjectReference, "not spam", "not spam");
        setup.addObject(spamXObjectReference, "XWiki.XWikiComments", "comment", "line1\ngreat hotline\nline2");
        assertTrue(vp.getErrorContent().contains(SPAM_MESSAGE), "Got: [" + vp.getErrorContent() + "]");

        // Verify that the user is disabled (navigate to a page and verify it cannot be viewed)
        setup.gotoPage("Whatever", "whatever");
        assertTrue(driver.findElementWithoutWaiting(By.className("xwikimessage")).getText().contains(
            "Your account has been disabled"));

        // Verify that the matching spam tries have been logged, most recent first
        setup.loginAsSuperAdmin();
        List<AntiSpamLogPage.Entry> entries = AntiSpamLogPage.gotoPage().getEntries();
        assertLogEntry(entries.get(4), "xwiki:XWiki.spamuser", spamInContentReference, "hotline = [...",
            "Save cancelled", "Yes", "Handled automatically");
        assertLogEntry(entries.get(3), "xwiki:XWiki.superadmin", spamInContentReference, "hotline = [...",
            "Save cancelled", "No", "Handled automatically");
        assertLogEntry(entries.get(2), "xwiki:XWiki.spamuser", spamInTitleReference,
            "hotline now! = [...call hotline now!...]", "Save cancelled", "Yes", "Handled automatically");
        assertLogEntry(entries.get(1), "xwiki:XWiki.spamuser", spamHotlineReference, "hotline = [...spam-hotline...]",
            "Save cancelled", "Yes", "Handled automatically");
        assertLogEntry(entries.get(0), "xwiki:XWiki.spamuser", spamXObjectReference, "hotline = [...",
            "Save cancelled", "Yes", "Handled automatically");
        assertTrue(entries.get(0).getMatches().contains("line1 great hotline line2"),
            entries.get(0).getMatches());

        // Verify that the spam user has been banned and the ip logged
        vp = setup.gotoPage(IP_ADDRESSES);
        assertTrue(StringUtils.isNotEmpty(vp.getContent()));
        // Remove the IP so that we can navigate to the Admin page below (strangely the admin page does a save)
        wep = vp.editWiki();
        wep.setContent("");
        wep.clickSaveAndContinue();
        vp = setup.gotoPage(DISABLED_USERS);
        assertEquals("xwiki:XWiki.spamuser", vp.getContent());

        // Verify that we can disable the Spam Checking feature. Note that we also need to do this so that the
        // pages we create below do not trigger spam checks... Thus, we also verify that spam is no longer caught.
        administrationPage = AdministrationPage.gotoPage();
        administrationPage.clickSection("Other", "AntiSpam");
        asasp = new AntiSpamAdministrationSectionPage();
        asasp.setSpamCheckingActive(false);
        asasp.clickSave();

        // Step 2: We verify the spam cleaning feature

        // Delete pages as superadmin user
        setup.deletePage(spamInContentReference);
        setup.deletePage(spamInTitleReference);
        setup.deletePage(spamHotlineReference);
        setup.deletePage(spamXObjectReference);
        // A page created by someone else, which the spammer changes below: deleting the spammer reverts it.
        DocumentReference revertedReference = new DocumentReference("reverted", baseReference);
        setup.deletePage(revertedReference);
        setup.createPage(revertedReference, "content by the admin", "reverted");

        // Log in as the spam user
        // Re-create the user to continue with the test
        setup.deletePage("XWiki", "spamuser");
        setup.createUserAndLogin("spamuser", "password");

        // Create a page with some spam in its content (we put the spam content in a multiline to verify multiline
        // checking works)
        setup.createPage(spamInContentReference, "line1\ngreat hotline\nline2", "not spam");
        // Create a page with some spam in its title
        setup.createPage(spamInTitleReference, "not spam", "call hotline now!");
        // Create a page with some spam in the page name
        setup.createPage(spamHotlineReference, "not spam", "not spam");
        // Create a page with some spam in a comment xobject
        setup.createPage(spamXObjectReference, "not spam", "not spam");
        setup.addObject(spamXObjectReference, "XWiki.XWikiComments", "comment", "line1\ngreat hotline\nline2");

        // Let's create a page without spam but created by the spamuser to verify it's listed in the related pages
        // below.
        DocumentReference relatedReference = new DocumentReference("relatedpage", baseReference);
        setup.createPage(relatedReference, "no spam in it", "relatedpage");
        setup.createPage(revertedReference, "content by the spammer", "reverted");

        // Log in as superadmin
        setup.loginAsSuperAdmin();

        // Modify a document with spam to verify that we don't try to remove that modification since it comes from
        // a user having admin rights + verify that the UI shows that the superadmin user won't be removed
        Page page = setup.rest().page(spamInContentReference);
        // We keep the old content (with the spam that the admin user has not seen) + add new content
        page.setContent("new content by admin user\n" + "line1\ngreat hotline\nline2");
        setup.rest().save(page, 202);

        // Search for a spam keyword and verify the results: the pages found, grouped by author.
        AntiSpamFindSpamTab findSpam = AntiSpamFindSpamTab.gotoPage().findSpam("hotline", 1);
        assertEquals(List.of("xwiki:XWiki.spamuser", "xwiki:XWiki.superadmin Protected"), findSpam.getAuthors());
        assertEquals(Set.of(spamHotlineReference.toString(), spamInTitleReference.toString(),
            spamXObjectReference.toString()), Set.copyOf(findSpam.getPages("xwiki:XWiki.spamuser")));
        assertEquals(List.of(spamInContentReference.toString()), findSpam.getPages("xwiki:XWiki.superadmin"));
        // The protected users cannot be deleted, the other authors are selected by default, with their events.
        assertFalse(findSpam.canDelete("xwiki:XWiki.superadmin"));
        assertTrue(findSpam.isSelected("xwiki:XWiki.spamuser"));
        assertTrue(findSpam.getEventCount("xwiki:XWiki.spamuser").matches("\\d+ events?"),
            findSpam.getEventCount("xwiki:XWiki.spamuser"));

        // The changes of the spammer are listed too, with their events.
        AntiSpamUserChangesTab userChanges = AntiSpamUserChangesTab.gotoPage("XWiki.spamuser");
        assertTrue(userChanges.getPagesChangedLast().contains(relatedReference.toString()),
            userChanges.getPagesChangedLast().toString());
        assertEquals(List.of(spamInContentReference.toString()), userChanges.getPagesChangedAfterwards());
        assertTrue(userChanges.getEventCount() >= 5);
        assertFalse(AntiSpamUserChangesTab.gotoPage("XWiki.superadmin").canDelete());

        // Delete the spammer: what will be deleted is listed first, the pages changed by the spammer, except their
        // profile, deleted with them, and the page that the admin changed afterwards, to clean by hand.
        AntiSpamDeleteAuthorsPage deleteAuthors =
            AntiSpamFindSpamTab.gotoPage().findSpam("hotline", 1).deleteAuthors("xwiki:XWiki.spamuser");
        assertEquals(List.of("xwiki:XWiki.spamuser"), deleteAuthors.getAuthorsToDelete());
        assertEquals(Set.of(relatedReference.toString(), spamHotlineReference.toString(),
            spamInTitleReference.toString(), spamXObjectReference.toString(), revertedReference.toString()),
            Set.copyOf(deleteAuthors.getCleanablePages()));
        // The pages the spammer created and nobody else changed are deleted, the page the admin created is reverted.
        assertEquals(Set.of(relatedReference.toString(), spamHotlineReference.toString(),
            spamInTitleReference.toString(), spamXObjectReference.toString()),
            Set.copyOf(deleteAuthors.getDeletedPages()));
        assertEquals(List.of(revertedReference.toString()), deleteAuthors.getRevertedPages());
        assertEquals(List.of(spamInContentReference.toString()), deleteAuthors.getPagesToCleanByHand());
        assertEquals(List.of("User [xwiki:XWiki.spamuser] has been deleted, with their changes and their events."),
            deleteAuthors.confirm().getResultMessages());

        // Verify that the Spam pages have been deleted
        assertFalse(setup.pageExists("XWiki", "spamuser"));
        assertFalse(setup.rest().exists(spamInTitleReference));
        assertFalse(setup.rest().exists(spamHotlineReference));
        assertFalse(setup.rest().exists(spamXObjectReference));
        assertFalse(setup.rest().exists(relatedReference));
        // The page changed by the spammer after the admin is back to the admin's version.
        Page revertedPage = setup.rest().get(revertedReference);
        assertEquals("content by the admin", revertedPage.getContent());

        // Verify that "spam-in-content" page still exists since a new revision has been created above by the superadmin
        // user, with the spam of revision 1.1, which is kept to be cleaned by hand.
        assertTrue(setup.rest().exists(spamInContentReference));

        // The deletion is logged, with the content found by the search, as confirmed spam.
        assertLogEntry(AntiSpamLogPage.gotoPage().getEntries("xwiki:XWiki.spamuser").get(0), "xwiki:XWiki.spamuser",
            new DocumentReference("xwiki", "XWiki", "spamuser"), "hotline", "Deleted by an administrator", "No",
            "Confirmed spam");

        // Search again to ensure everything's been deleted
        findSpam = AntiSpamFindSpamTab.gotoPage().findSpam("hotline", 1);
        assertEquals(List.of("xwiki:XWiki.superadmin Protected"), findSpam.getAuthors());

        // Delete the event of a change that doesn't need a review: it's no longer listed. The changes are listed most
        // recent first. The changes of the known users, such as the superadmin who makes them here, are hidden by
        // default.
        DocumentReference noReviewReference = new DocumentReference("no-review", baseReference);
        setup.createPage(noReviewReference, "no spam", "no spam");
        String noReviewPage = noReviewReference.toString();
        home = AntiSpamHomePage.gotoPage().setHideKnownUsers(false).waitUntilChangeListed(noReviewPage);
        assertTrue(home.getRecentChangePages().get(0).startsWith(noReviewPage + " "), home.getRecentChangePages()
            .toString());
        home = home.deleteRecentChanges(1);
        assertTrue(home.getRecentChangePages().stream().noneMatch(text -> text.startsWith(noReviewPage + " ")),
            home.getRecentChangePages().toString());

        // Mark a change and the older ones as reviewed: only the more recent changes are listed.
        DocumentReference reviewedReference = new DocumentReference("reviewed", baseReference);
        setup.createPage(reviewedReference, "no spam", "no spam");
        // A change is dated to the second, as its page: make the next change in a later second, so that it's listed
        // before this one.
        long reviewedSecond = setup.rest().<Page>get(reviewedReference).getModified().getTimeInMillis() / 1000;
        while (System.currentTimeMillis() / 1000 <= reviewedSecond) {
            Thread.sleep(100);
        }
        DocumentReference notReviewedReference = new DocumentReference("not-reviewed", baseReference);
        setup.createPage(notReviewedReference, "no spam", "no spam");
        home = AntiSpamHomePage.gotoPage().setHideKnownUsers(false)
            .waitUntilChangeListed(notReviewedReference.toString());
        assertTrue(home.getRecentChangePages().get(1).startsWith(reviewedReference + " "),
            home.getRecentChangePages().toString());
        home = home.markReviewedUpTo(2);
        assertEquals(1, home.getRecentChangesCount());
        assertTrue(home.getRecentChangePages().get(0).startsWith(notReviewedReference + " "),
            home.getRecentChangePages().toString());

        // Mark the recent changes as reviewed: they're no longer listed, unless asked.
        assertTrue(home.getRecentChangesCount() > 0);
        home = home.markAllAsReviewed();
        assertTrue(home.getReviewState().startsWith("Reviewed up to"), home.getReviewState());
        assertEquals(0, home.getRecentChangesCount());
        assertTrue(home.setOnlyNotReviewed(false).getRecentChangesCount() > 0);
    }

    @Test
    @Order(2)
    void verifyInactiveUserCleaning(TestUtils setup, TestReference testReference, XWikiWebDriver driver)
        throws Exception
    {
        setup.loginAsSuperAdmin();

        // Create user profile pages with a date in the past so that they're considered inactive.
        setup.createUser("InactiveUser", "pass", null);
        setup.createUser("KeptUser", "pass", null);
        // Note: the content requires PR, so it's excluded from the PR checker in the @UITest annotation.
        SpaceReference baseReference = testReference.getLastSpaceReference();
        DocumentReference tmpReference = new DocumentReference("InactiveUserSetup", baseReference);
        setup.createPage(tmpReference, "{{velocity}}\n"
            + "#set ($calendar = $datetool.systemCalendar)\n"
            + "#set ($discard = $calendar.add(5, -60))\n"
            + "#set ($oldDate = $calendar.time)\n"
            + "\n"
            + "#foreach ($user in ['XWiki.InactiveUser', 'XWiki.KeptUser'])\n"
            + "#set ($mydoc = $xwiki.getDocument($user))\n"
            + "#set ($discard = $mydoc.document.setDate($oldDate))\n"
            + "\n"
            + "## Prevents XWiki from setting the current date on save.\n"
            + "## Note that it'll also not create a new revision\n"
            + "#set ($discard = $mydoc.document.setContentDirty(false))\n"
            + "#set ($discard = $mydoc.document.setMetaDataDirty(false))\n"
            + "\n"
            + "#set ($discard = $mydoc.save())\n"
            + "#end\n"
            + "{{/velocity}}", "");
        AntiSpamHomePage homePage = AntiSpamHomePage.gotoPage();
        AntiSpamInactiveUsersPage aiup = homePage.clickFindInactiveUsers();
        assertEquals(List.of("xwiki:XWiki.InactiveUser", "xwiki:XWiki.KeptUser"),
            aiup.getInactiveUsers().stream().sorted().toList());

        // Delete only the selected inactive user, after a confirmation listing the users to delete.
        aiup.unselectUser("xwiki:XWiki.KeptUser");
        aiup = aiup.deleteSelectedUsers();
        assertEquals(List.of("xwiki:XWiki.InactiveUser"), aiup.getUsersToDelete());
        aiup = aiup.confirmDelete();
        // The success macro outputs a "Success" text alternative for its icon.
        assertEquals("Success\nThe selected users have been deleted.", aiup.getMessage());
        assertEquals(List.of("xwiki:XWiki.KeptUser"), aiup.getInactiveUsers());
        assertFalse(setup.pageExists("XWiki", "InactiveUser"));
        assertTrue(setup.pageExists("XWiki", "KeptUser"));

        // Delete the other one.
        aiup = aiup.deleteSelectedUsers().confirmDelete();
        assertTrue(aiup.hasNoInactiveUser());
        assertFalse(setup.pageExists("XWiki", "KeptUser"));
    }

    @Test
    @Order(3)
    void verifyProfileLinksOfUntrustedUsers(TestUtils setup) throws Exception
    {
        setup.loginAsSuperAdmin();
        setSpamCheckingActive(true);
        setup.deletePage("XWiki", "linkspammer");
        setup.createUserAndLogin("linkspammer", "password");
        DocumentReference profileReference = new DocumentReference("xwiki", "XWiki", "linkspammer");

        // A link to an allowed domain can be added to the profile of a new user.
        setup.updateObject(profileReference, USER_CLASS, 0, "comment", "See https://github.com/linkspammer");
        assertEquals("See https://github.com/linkspammer", getUserProperty(setup, profileReference, "comment"));

        // A link to any other domain is considered as spam, since the user hasn't contributed anything else yet.
        setup.updateObject(profileReference, USER_CLASS, 0, "comment", "[[Casino>>https://casino.example/]]");
        assertTrue(new ViewPage().getErrorContent().contains(SPAM_MESSAGE),
            "Got: [" + new ViewPage().getErrorContent() + "]");

        setup.loginAsSuperAdmin();
        assertEquals("See https://github.com/linkspammer", getUserProperty(setup, profileReference, "comment"));
        assertEquals("0", getUserProperty(setup, profileReference, "active"));
        AntiSpamLogPage.Entry entry = AntiSpamLogPage.gotoPage().getEntries().get(0);
        assertLogEntry(entry, "xwiki:XWiki.linkspammer", profileReference, "https://casino.example/ = [...",
            "Save cancelled", "Yes", "Handled automatically");
        assertEquals("Links in the profile of an untrusted user", entry.getReason());

        // Clean up so that the IP address of the test doesn't make the saves of the following tests fail.
        setup.deletePage(IP_ADDRESSES);
        setSpamCheckingActive(false);
    }

    @Test
    @Order(4)
    void verifyScan(TestUtils setup, TestReference testReference) throws Exception
    {
        // Save spam while spam checking is not active, as a user and as an admin (who is protected).
        setup.loginAsSuperAdmin();
        DocumentReference userSpamReference = new DocumentReference("user-spam", testReference.getLastSpaceReference());
        DocumentReference adminSpamReference =
            new DocumentReference("admin-spam", testReference.getLastSpaceReference());
        setup.deletePage(userSpamReference);
        setup.deletePage("XWiki", "scanspammer");
        setup.createPage(adminSpamReference, "Call our hotline", "Support");
        setup.createUserAndLogin("scanspammer", "password");
        setup.createPage(userSpamReference, "Call the hotline now", "Offer");

        setup.loginAsSuperAdmin();
        setSpamCheckingActive(true);
        AntiSpamHomePage.gotoPage().clickScanNow().scanRecentChanges(1);

        DocumentReference spammerReference = new DocumentReference("xwiki", "XWiki", "scanspammer");
        assertEquals("0", getUserProperty(setup, spammerReference, "active"));
        AntiSpamLogPage logPage = AntiSpamLogPage.gotoPage();
        List<AntiSpamLogPage.Entry> userEntries = logPage.getEntries(userSpamReference.toString());
        assertEquals(1, userEntries.size());
        // The keyword is a regular expression matching up to the end of the text.
        assertLogEntry(userEntries.get(0), "xwiki:XWiki.scanspammer", userSpamReference, "hotline now = [...",
            "Found by a scan", "Yes", "Handled automatically");
        List<AntiSpamLogPage.Entry> adminEntries = logPage.getEntries(adminSpamReference.toString());
        assertEquals(1, adminEntries.size());
        assertLogEntry(adminEntries.get(0), "xwiki:XWiki.superadmin", adminSpamReference, "hotline = [...",
            "Found by a scan", "No", "To review");
        // Only the spam left in the page of the protected user needs a review.
        logPage = AntiSpamLogPage.gotoPageToReview();
        assertEquals(1, logPage.getEntries(adminSpamReference.toString()).size());
        assertTrue(logPage.getEntries(userSpamReference.toString()).isEmpty());

        // Record that it's not spam: the entry is kept, but is no longer to review.
        AntiSpamLogEntryPage entryPage =
            logPage.openEntry(1).review(AntiSpamLogEntryPage.ReviewStatus.NOT_SPAM, "Support hotline");
        // The sheet gives a title to the entries, which have none.
        assertTrue(entryPage.getDocumentTitle().startsWith("Spam Log Entry of 20"), entryPage.getDocumentTitle());
        assertEquals("Not spam", entryPage.getValue("Status"));
        assertEquals("Support hotline", entryPage.getValue("Review Note"));
        assertTrue(AntiSpamLogPage.gotoPageToReview().getEntries(adminSpamReference.toString()).isEmpty());
        logPage = AntiSpamLogPage.gotoPage();
        assertEquals("Not spam", logPage.getEntries(adminSpamReference.toString()).get(0).getStatus());

        // The log of the versions older than 1.14.0 is only linked when it exists.
        assertFalse(logPage.hasOldLogLink());
        setup.createPage(OLD_LOGS, "old entries", "Old Logs");
        assertTrue(AntiSpamLogPage.gotoPage().hasOldLogLink());
        setup.deletePage(OLD_LOGS);

        // Scanning the same pages again doesn't log their spam again.
        int entryCount = AntiSpamLogPage.gotoPage().getEntries().size();
        AntiSpamScanPage.gotoPage().scanRecentChanges(1);
        assertEquals(entryCount, AntiSpamLogPage.gotoPage().getEntries().size());

        // Search for spam with the spam keywords: the pages matching them are listed, without logging nor disabling
        // anything. The pages of disabled users are listed too since their spam is still there.
        AntiSpamFindSpamTab findSpam = AntiSpamFindSpamTab.gotoPage().findSpam(null, 1);
        List<String> pages = new ArrayList<>();
        for (String author : List.of("xwiki:XWiki.superadmin", "xwiki:XWiki.scanspammer")) {
            pages.addAll(findSpam.getPages(author));
        }
        assertTrue(pages.contains(adminSpamReference.toString()), pages.toString());
        assertTrue(pages.contains(userSpamReference.toString()), pages.toString());
        assertEquals(entryCount, AntiSpamLogPage.gotoPage().getEntries().size());

        String messages;

        // The spammer that has just been disabled is not deleted, to leave time to enable it again if needed, and the
        // inactive users are not deleted by default.
        messages = String.join("\n",
            AntiSpamHomePage.gotoPage().clickCleanUpUsers().cleanUpNow().getLastCleanupMessages());
        assertTrue(messages.contains("Found [0] users disabled as spammers more than [30] days ago."), messages);
        assertFalse(messages.contains("haven't contributed"), messages);
        assertEquals("0", getUserProperty(setup, spammerReference, "active"));

        // Confirming the spam of the user lists what it deletes, then deletes for good the user, their page and their
        // events, so that no trace of the spam remains in the wiki.
        DocumentReference traceReference = new DocumentReference("traces", testReference.getLastSpaceReference());
        setup.createPage(traceReference, "{{velocity}}\n"
            + "#set ($query = $services.antispam.createEventQuery().eq('user', 'xwiki:XWiki.scanspammer'))\n"
            + "events: $services.antispam.searchEvents($query).size(), recycle bin: "
            + "$xwiki.getDeletedDocuments('" + setup.serializeReference(new LocalDocumentReference(userSpamReference)) + "', '').size() "
            + "$xwiki.getDeletedDocuments('XWiki.scanspammer', '').size()\n"
            + "{{/velocity}}", "");
        assertNotEquals("events: 0, recycle bin: 0 0", setup.gotoPage(traceReference).getContent());
        entryPage = AntiSpamLogPage.gotoPage().openEntry(userSpamReference.toString()).confirmSpam("Hotline spam");
        List<String> itemsToDelete = entryPage.getItemsToDelete();
        assertEquals("their profile xwiki:XWiki.scanspammer, with its history", itemsToDelete.get(0));
        assertTrue(itemsToDelete.contains(userSpamReference.toString()), itemsToDelete.toString());
        entryPage = entryPage.confirmDeletion();
        assertEquals("Confirmed spam", entryPage.getValue("Status"));
        assertFalse(setup.rest().exists(userSpamReference));
        assertFalse(setup.rest().exists(spammerReference));
        assertEquals("events: 0, recycle bin: 0 0", setup.gotoPage(traceReference).getContent());

        setSpamCheckingActive(false);
        setup.deletePage(adminSpamReference);
        setup.deletePage(traceReference);
    }

    private void assertLogEntry(AntiSpamLogPage.Entry entry, String author, DocumentReference documentReference,
        String matchesStart, String source, String userDisabled, String status)
    {
        assertEquals(author, entry.getAuthor());
        assertEquals(documentReference.toString(), entry.getPage());
        assertTrue(entry.getMatches().startsWith(matchesStart), entry.getMatches());
        assertEquals(source, entry.getSource());
        assertEquals(userDisabled, entry.getUserDisabled());
        assertEquals(status, entry.getStatus());
    }

    private void setSpamCheckingActive(boolean active)
    {
        AdministrationPage administrationPage = AdministrationPage.gotoPage();
        administrationPage.clickSection("Other", "AntiSpam");
        AntiSpamAdministrationSectionPage asasp = new AntiSpamAdministrationSectionPage();
        asasp.setSpamCheckingActive(active);
        asasp.clickSave();
    }

    private String getUserProperty(TestUtils setup, DocumentReference profileReference, String propertyName)
        throws Exception
    {
        org.xwiki.rest.model.jaxb.Object userObject =
            setup.rest().get(new ObjectReference(USER_CLASS + "[0]", profileReference));
        return userObject.getProperties().stream().filter(property -> propertyName.equals(property.getName()))
            .map(Property::getValue).findFirst().orElse(null);
    }
}
