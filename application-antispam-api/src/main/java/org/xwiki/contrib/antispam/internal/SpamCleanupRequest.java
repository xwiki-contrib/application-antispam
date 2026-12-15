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

/**
 * The request of the job deleting the users disabled as spammers whose only contribution is their own profile (for
 * good) and the users who haven't contributed (to the recycle bin), for longer than configured.
 *
 * @version $Id$
 * @since 1.14.0
 */
public class SpamCleanupRequest extends DeleteAuthorRequest
{
    /**
     * The type of the cleanup job, also used as its id.
     */
    public static final String JOB_TYPE = "antispamCleanup";

    private static final long serialVersionUID = 1L;

    /**
     * Creates a request with the cleanup job id, moving the inactive users to the recycle bin without recording the
     * deletions in the activity stream.
     */
    public SpamCleanupRequest()
    {
        setId(Collections.singletonList(JOB_TYPE));
        setToRecycleBin(true);
        setSkipEventStream(true);
        setVerbose(true);
    }
}
