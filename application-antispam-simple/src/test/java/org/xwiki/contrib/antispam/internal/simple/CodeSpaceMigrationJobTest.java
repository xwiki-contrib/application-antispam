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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.job.DefaultRequest;
import org.xwiki.job.event.status.JobProgressManager;
import org.xwiki.job.internal.DefaultJobProgressManager;
import org.xwiki.observation.internal.DefaultObservationManager;
import org.xwiki.test.LogLevel;
import org.xwiki.test.annotation.ComponentList;
import org.xwiki.test.junit5.LogCaptureExtension;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectComponentManager;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;
import org.xwiki.test.mockito.MockitoComponentManager;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;

/**
 * Unit tests for {@link CodeSpaceMigrationJob}.
 *
 * @version $Id$
 */
@ComponentTest
@ComponentList({ DefaultObservationManager.class, DefaultJobProgressManager.class })
class CodeSpaceMigrationJobTest
{
    @InjectMockComponents
    private CodeSpaceMigrationJob job;

    @MockComponent
    private CodeSpaceMigration migration;

    @InjectComponentManager
    private MockitoComponentManager componentManager;

    @RegisterExtension
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.ERROR);

    @Test
    void runMigrates() throws Exception
    {
        this.job.initialize(new DefaultRequest());
        this.job.run();

        verify(this.migration).migrate();
        assertNull(this.job.getStatus().getError());
    }

    @Test
    void runFollowsTheProgressOfTheMovedPages() throws Exception
    {
        // Each move of a page reports the progress of its link updates on a level of its own.
        JobProgressManager progressManager = this.componentManager.getInstance(JobProgressManager.class);
        doAnswer(invocation -> {
            for (int i = 0; i < 2; i++) {
                progressManager.pushLevelProgress(1, this);
                progressManager.popLevelProgress(this);
            }
            return null;
        }).when(this.migration).migrate();

        this.job.initialize(new DefaultRequest());
        this.job.run();

        // An error would be logged if the moves had no step of the job to report their progress in.
        assertNull(this.job.getStatus().getError());
        assertEquals(1.0, this.job.getStatus().getProgress().getOffset());
    }

    @Test
    void runReportsTheFailureOfTheMigration() throws Exception
    {
        AntiSpamException error = new AntiSpamException("error");
        doThrow(error).when(this.migration).migrate();

        this.job.initialize(new DefaultRequest());
        this.job.run();

        assertEquals(error, this.job.getStatus().getError());
        assertEquals("Exception thrown during job execution", this.logCapture.getMessage(0));
    }
}
