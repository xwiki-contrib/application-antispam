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
package org.xwiki.contrib.antispam.internal;

import java.util.Collections;
import java.util.List;
import java.util.Map;

import jakarta.inject.Inject;
import jakarta.inject.Named;

import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.antispam.SpamCleaner;
import org.xwiki.contrib.antispam.SpamLog;
import org.xwiki.contrib.antispam.SpamLogEntry;
import org.xwiki.job.AbstractJob;
import org.xwiki.job.DefaultJobStatus;
import org.xwiki.model.reference.DocumentReference;

/**
 * Purges spammers in the background, one after the other (see {@link SpamCleaner#purgeAuthor(DocumentReference)}),
 * since purging a spammer who changed many pages can take longer than an HTTP request is allowed to.
 *
 * @version $Id$
 * @since 1.14.0
 */
@Component
@Named(PurgeAuthorsRequest.JOB_TYPE)
public class PurgeAuthorsJob extends AbstractJob<PurgeAuthorsRequest, DefaultJobStatus<PurgeAuthorsRequest>>
{
    @Inject
    private SpamCleaner cleaner;

    @Inject
    private SpamLog spamLog;

    @Override
    public String getType()
    {
        return PurgeAuthorsRequest.JOB_TYPE;
    }

    @Override
    protected void runInternal() throws Exception
    {
        List<DocumentReference> authorReferences = this.request.getAuthorReferences();
        this.progressManager.pushLevelProgress(authorReferences.size(), this);
        try {
            for (DocumentReference authorReference : authorReferences) {
                this.progressManager.startStep(this);
                if (this.status.isCanceled()) {
                    break;
                }
                purge(authorReference);
            }
        } finally {
            this.progressManager.popLevelProgress(this);
        }
    }

    private void purge(DocumentReference authorReference)
    {
        try {
            if (this.cleaner.purgeAuthor(authorReference)) {
                this.logger.info("User [{}] has been deleted, with their changes and their events.", authorReference);
                log(authorReference);
            } else {
                this.logger.warn("User [{}] hasn't been deleted since it's a protected user.", authorReference);
            }
        } catch (Exception e) {
            // Go on with the other spammers.
            this.logger.error("Failed to delete user [{}].", authorReference, e);
        }
    }

    /**
     * Record the deletion in the spam log, as spam confirmed by the administrator who asked for it.
     */
    private void log(DocumentReference authorReference)
    {
        Map<DocumentReference, Map<String, String>> loggedMatches = this.request.getLoggedMatches();
        if (loggedMatches == null) {
            return;
        }
        try {
            Map<String, String> matches = loggedMatches.getOrDefault(authorReference, Collections.emptyMap());
            SpamLogEntry entry = new SpamLogEntry(authorReference, authorReference,
                matches.isEmpty() ? SpamLogEntry.Reason.ADMINISTRATOR : SpamLogEntry.Reason.KEYWORDS,
                SpamLogEntry.Source.MANUAL);
            entry.setMatchedContent(matches);
            entry.setStatus(SpamLogEntry.Status.SPAM);
            entry.setReviewerReference(this.request.getReviewerReference());
            this.spamLog.log(entry);
        } catch (Exception e) {
            this.logger.error("Failed to record the deletion of user [{}] in the spam log.", authorReference, e);
        }
    }
}
