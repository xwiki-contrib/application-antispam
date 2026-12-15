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

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import org.xwiki.contrib.antispam.KeywordMatch;
import org.xwiki.job.DefaultJobStatus;
import org.xwiki.job.event.status.JobStatus;
import org.xwiki.logging.LoggerManager;
import org.xwiki.observation.ObservationManager;

/**
 * Status of the spam scan job, holding the pages found when searching for spam with keywords.
 *
 * @version $Id$
 * @since 1.14.0
 */
public class SpamScanJobStatus extends DefaultJobStatus<SpamScanRequest>
{
    private final List<KeywordMatch> keywordMatches = new ArrayList<>();

    /**
     * @param jobType the type of the job
     * @param request the request of the job
     * @param parentJobStatus the status of the parent job, if any
     * @param observationManager the observation manager
     * @param loggerManager the logger manager
     */
    public SpamScanJobStatus(String jobType, SpamScanRequest request, JobStatus parentJobStatus,
        ObservationManager observationManager, LoggerManager loggerManager)
    {
        super(jobType, request, parentJobStatus, observationManager, loggerManager);
    }

    /**
     * @param match a page matching the keywords searched
     */
    public synchronized void addKeywordMatch(KeywordMatch match)
    {
        this.keywordMatches.add(match);
    }

    /**
     * @return the pages matching the keywords searched
     */
    public synchronized List<KeywordMatch> getKeywordMatches()
    {
        return Collections.unmodifiableList(new ArrayList<>(this.keywordMatches));
    }
}
