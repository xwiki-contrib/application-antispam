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
package org.xwiki.contrib.antispam.internal.simple;

import java.util.ArrayList;
import java.util.List;

import javax.inject.Inject;
import javax.inject.Named;
import javax.inject.Provider;

import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.contrib.antispam.SpamCleaner;
import org.xwiki.contrib.antispam.internal.DeleteAuthorsJob;
import org.xwiki.contrib.antispam.internal.SpamCleanupRequest;
import org.xwiki.model.reference.DocumentReference;

import com.xpn.xwiki.XWikiContext;

/**
 * Purge the users disabled as spammers and delete, to the recycle bin, the users who haven't contributed, for longer
 * than configured, so that their profiles (and the spam they contain) don't stay in the wiki while leaving some time to
 * re-enable the users wrongly disabled. A purge cannot be undone, so it's only done for the spammers whose only
 * contribution is their own profile: the others wait for an admin to delete them with their changes, from the AntiSpam
 * home page, since a spam keyword matching a legitimate change would otherwise delete real content.
 *
 * @version $Id$
 * @since 1.14.0
 */
@Component
@Named(SpamCleanupRequest.JOB_TYPE)
public class SpamCleanupJob extends DeleteAuthorsJob
{
    /**
     * The maximum number of inactive users deleted at once, the next ones being deleted by the next cleanups.
     */
    private static final int MAX_INACTIVE_USERS = 1000;

    /**
     * The number of days without contribution after which the "Find Inactive Users" page lists a user: the cleanup
     * never deletes a user that this page doesn't list, so that admins can see who is going to be deleted.
     */
    private static final int MIN_INACTIVE_DAYS = 30;

    @Inject
    private SpamCheckerModel model;

    @Inject
    private SpamCleaner cleaner;

    @Inject
    private Provider<XWikiContext> xcontextProvider;

    @Override
    public String getType()
    {
        return SpamCleanupRequest.JOB_TYPE;
    }

    @Override
    protected void runInternal() throws Exception
    {
        XWikiContext xcontext = this.xcontextProvider.get();
        // Delete as superadmin, whatever the user that started the cleanup (e.g. the user of a scheduler job). Only
        // code with Programming Rights can start the cleanup.
        DocumentReference userReference = xcontext.getUserReference();
        xcontext.setUserReference(new DocumentReference(xcontext.getMainXWiki(), "XWiki", "superadmin"));
        try {
            List<DocumentReference> disabledAuthorReferences = getDisabledAuthors();
            purge(disabledAuthorReferences);
            List<DocumentReference> authorReferences = new ArrayList<>();
            for (DocumentReference inactiveAuthorReference : getInactiveAuthors()) {
                if (!disabledAuthorReferences.contains(inactiveAuthorReference)) {
                    authorReferences.add(inactiveAuthorReference);
                }
            }
            if (authorReferences.isEmpty()) {
                if (disabledAuthorReferences.isEmpty()) {
                    this.logger.info("No user to delete.");
                }
            } else {
                this.request.setAuthorReferences(authorReferences);
                // Protected users are not deleted.
                super.runInternal();
                // The users deleted aren't disabled spammers anymore (in case an inactive user was disabled too): if
                // they're restored from the recycle bin, it's because they aren't spammers.
                List<DocumentReference> deletedReferences = new ArrayList<>();
                for (DocumentReference authorReference : authorReferences) {
                    if (!xcontext.getWiki().exists(authorReference, xcontext)) {
                        deletedReferences.add(authorReference);
                    }
                }
                if (!deletedReferences.isEmpty()) {
                    this.model.removeDisabledUsers(deletedReferences);
                }
            }
        } finally {
            xcontext.setUserReference(userReference);
        }
    }

    private void purge(List<DocumentReference> spammerReferences) throws AntiSpamException
    {
        for (DocumentReference spammerReference : spammerReferences) {
            if (this.status.isCanceled()) {
                break;
            }
            if (this.cleaner.hasContributedOutsideProfile(spammerReference)) {
                this.logger.info("User [{}] is kept since they've changed other pages than their profile: delete "
                    + "them with their changes from the \"Find a user's changes\" tab of the AntiSpam home page.",
                    spammerReference);
            } else if (this.cleaner.purgeAuthor(spammerReference)) {
                this.logger.info("User [{}] has been deleted, with their profile history and their events.",
                    spammerReference);
            }
        }
    }

    private List<DocumentReference> getInactiveAuthors() throws AntiSpamException
    {
        List<DocumentReference> authorReferences = new ArrayList<>();
        int configuredDelay = this.model.getInactiveUserDeletionDelay();
        if (configuredDelay > 0) {
            int delay = Math.max(configuredDelay, MIN_INACTIVE_DAYS);
            // The users listed by the "Find Inactive Users" page (which excludes the protected users), except the ones
            // with an avatar, which is a sign of a real person who may just not edit pages.
            authorReferences.addAll(this.cleaner.getInactiveAuthors(delay, false, MAX_INACTIVE_USERS));
            this.logger.info("Found [{}] users who haven't contributed for more than [{}] days.",
                authorReferences.size(), delay);
        }
        return authorReferences;
    }

    private List<DocumentReference> getDisabledAuthors() throws AntiSpamException
    {
        List<DocumentReference> authorReferences = new ArrayList<>();
        int delay = this.model.getDisabledUserDeletionDelay();
        if (delay > 0) {
            authorReferences.addAll(this.cleaner.getDisabledSpammers(delay));
            this.logger.info("Found [{}] users disabled as spammers more than [{}] days ago.",
                authorReferences.size(), delay);
        }
        return authorReferences;
    }
}
