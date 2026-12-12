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
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import javax.inject.Inject;
import javax.inject.Named;
import javax.inject.Provider;

import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.contrib.antispam.SpamCleaner;
import org.xwiki.contrib.antispam.internal.DeleteAuthorsJob;
import org.xwiki.contrib.antispam.internal.SpamCleanupRequest;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.DocumentReferenceResolver;
import org.xwiki.query.Query;
import org.xwiki.query.QueryException;
import org.xwiki.query.QueryManager;

import com.xpn.xwiki.XWikiContext;

/**
 * Delete, to the recycle bin, the users disabled as spammers and the users who haven't contributed, for longer than
 * configured, so that their profiles (and the spam they contain) don't stay in the wiki while leaving some time to
 * re-enable the users wrongly disabled.
 *
 * @version $Id$
 * @since 1.14
 */
@Component
@Named(SpamCleanupRequest.JOB_TYPE)
public class SpamCleanupJob extends DeleteAuthorsJob
{
    private static final long DAY = 24L * 60 * 60 * 1000;

    /**
     * The maximum number of inactive users deleted at once, the next ones being deleted by the next cleanups.
     */
    private static final int MAX_INACTIVE_USERS = 1000;

    /**
     * The users still disabled whose profile hasn't been modified since the given date, i.e. since they've been
     * disabled (re-enabling a user modifies its profile, and a disabled user cannot modify it).
     */
    private static final String DISABLED_USERS_QUERY = "select doc.fullName from Document doc, "
        + "doc.object(XWiki.XWikiUsers) as user where user.active = 0 and doc.date < :date";

    @Inject
    private SpamCheckerModel model;

    @Inject
    private QueryManager queryManager;

    @Inject
    private SpamCleaner cleaner;

    @Inject
    @Named("user")
    private DocumentReferenceResolver<String> userReferenceResolver;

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
            List<DocumentReference> authorReferences = getDisabledAuthors(xcontext);
            for (DocumentReference inactiveAuthorReference : getInactiveAuthors()) {
                if (!authorReferences.contains(inactiveAuthorReference)) {
                    authorReferences.add(inactiveAuthorReference);
                }
            }
            if (authorReferences.isEmpty()) {
                this.logger.info("No user to delete.");
            } else {
                this.request.setAuthorReferences(authorReferences);
                // Protected users are not deleted.
                super.runInternal();
            }
        } finally {
            xcontext.setUserReference(userReference);
        }
    }

    private List<DocumentReference> getInactiveAuthors() throws AntiSpamException
    {
        List<DocumentReference> authorReferences = new ArrayList<>();
        int delay = this.model.getInactiveUserDeletionDelay();
        if (delay > 0) {
            // The users listed by the "Find Inactive Users" page (which excludes the protected users), except the ones
            // with an avatar, which is a sign of a real person who may just not edit pages.
            authorReferences.addAll(this.cleaner.getInactiveAuthors(delay, false, MAX_INACTIVE_USERS));
            this.logger.info("Found [{}] users who haven't contributed for more than [{}] days.",
                authorReferences.size(), delay);
        }
        return authorReferences;
    }

    private List<DocumentReference> getDisabledAuthors(XWikiContext xcontext) throws QueryException
    {
        List<DocumentReference> authorReferences = new ArrayList<>();
        int delay = this.model.getDisabledUserDeletionDelay();
        if (delay > 0) {
            // Only delete the users disabled by the spam checker, not the ones disabled by admins.
            Set<DocumentReference> spammerReferences = new HashSet<>();
            for (String spammer : this.model.getDisabledUsers()) {
                spammerReferences.add(this.userReferenceResolver.resolve(spammer));
            }
            if (!spammerReferences.isEmpty()) {
                Query query = this.queryManager.createQuery(DISABLED_USERS_QUERY, Query.XWQL);
                query.setWiki(xcontext.getMainXWiki());
                query.bindValue("date", new Date(System.currentTimeMillis() - delay * DAY));
                for (String user : query.<String>execute()) {
                    DocumentReference authorReference = this.userReferenceResolver.resolve(user);
                    if (spammerReferences.contains(authorReference)) {
                        authorReferences.add(authorReference);
                    }
                }
            }
            this.logger.info("Found [{}] users disabled as spammers more than [{}] days ago.",
                authorReferences.size(), delay);
        }
        return authorReferences;
    }
}
