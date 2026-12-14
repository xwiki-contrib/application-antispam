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

import jakarta.inject.Inject;
import jakarta.inject.Named;

import org.xwiki.component.annotation.Component;
import org.xwiki.job.AbstractJob;
import org.xwiki.job.DefaultJobStatus;
import org.xwiki.job.DefaultRequest;

/**
 * Runs the {@link CodeSpaceMigration} in its own thread: the thread of the install job that triggers it still carries
 * the state of the extension installation, which the listeners of the saved pages read.
 *
 * @version $Id$
 * @since 1.14
 */
@Component
@Named(CodeSpaceMigrationJob.JOB_TYPE)
public class CodeSpaceMigrationJob extends AbstractJob<DefaultRequest, DefaultJobStatus<DefaultRequest>>
{
    /**
     * The type of the job.
     */
    public static final String JOB_TYPE = "antispamCodeSpaceMigration";

    @Inject
    private CodeSpaceMigration migration;

    @Override
    public String getType()
    {
        return JOB_TYPE;
    }

    @Override
    protected void runInternal() throws Exception
    {
        this.migration.migrate();
    }
}
