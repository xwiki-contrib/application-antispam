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

import org.xwiki.job.AbstractRequest;
import org.xwiki.model.reference.DocumentReference;

/**
 * Request of the job purging spammers (see {@link PurgeAuthorsJob}).
 *
 * @version $Id$
 * @since 1.14
 */
public class PurgeAuthorsRequest extends AbstractRequest
{
    /**
     * The type of the job, also used as its identifier so that only one purge runs at a time.
     */
    public static final String JOB_TYPE = "antispamPurge";

    private static final long serialVersionUID = 1L;

    private static final String AUTHOR_REFERENCES = "authorReferences";

    /**
     * Default constructor.
     */
    public PurgeAuthorsRequest()
    {
        setId(Collections.singletonList(JOB_TYPE));
    }

    /**
     * @param authorReferences the references to the spammers to purge
     */
    public void setAuthorReferences(List<DocumentReference> authorReferences)
    {
        setProperty(AUTHOR_REFERENCES, authorReferences);
    }

    /**
     * @return the references to the spammers to purge
     */
    public List<DocumentReference> getAuthorReferences()
    {
        return getProperty(AUTHOR_REFERENCES, Collections.emptyList());
    }
}
