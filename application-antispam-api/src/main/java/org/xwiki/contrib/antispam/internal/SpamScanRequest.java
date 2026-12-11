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
import java.util.Date;

import org.xwiki.job.AbstractRequest;

/**
 * The request of the job scanning pages for spam.
 *
 * @version $Id$
 * @since 1.14
 */
public class SpamScanRequest extends AbstractRequest
{
    /**
     * The type of the scan job, also used as its id.
     */
    public static final String JOB_TYPE = "antispamScan";

    private static final long serialVersionUID = 1L;

    private static final String SINCE = "since";

    private static final String PROFILES_ONLY = "profilesOnly";

    private static final String TESTED_KEYWORDS = "testedKeywords";

    /**
     * Creates a request with the scan job id.
     */
    public SpamScanRequest()
    {
        setId(Collections.singletonList(JOB_TYPE));
    }

    /**
     * @param since the date since when the pages to scan have been modified, {@code null} to scan all pages
     */
    public void setSince(Date since)
    {
        setProperty(SINCE, since);
    }

    /**
     * @return the date since when the pages to scan have been modified, {@code null} to scan all pages
     */
    public Date getSince()
    {
        return getProperty(SINCE);
    }

    /**
     * @param profilesOnly {@code true} to only scan the user profiles
     */
    public void setProfilesOnly(boolean profilesOnly)
    {
        setProperty(PROFILES_ONLY, profilesOnly);
    }

    /**
     * @return {@code true} to only scan the user profiles
     */
    public boolean isProfilesOnly()
    {
        return getProperty(PROFILES_ONLY, false);
    }

    /**
     * @param testedKeywords spam keywords to test, written as in the spam keywords page, to only list the pages
     *        matching them (nothing is disabled nor logged), or {@code null} to scan the pages for spam
     */
    public void setTestedKeywords(String testedKeywords)
    {
        setProperty(TESTED_KEYWORDS, testedKeywords);
    }

    /**
     * @return the spam keywords to test, or {@code null} to scan the pages for spam
     */
    public String getTestedKeywords()
    {
        return getProperty(TESTED_KEYWORDS);
    }
}
