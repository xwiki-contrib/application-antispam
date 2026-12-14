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

import java.util.List;

import jakarta.inject.Provider;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.xwiki.extension.ExtensionId;
import org.xwiki.extension.InstalledExtension;
import org.xwiki.extension.job.InstallRequest;
import org.xwiki.extension.job.UninstallRequest;
import org.xwiki.extension.repository.InstalledExtensionRepository;
import org.xwiki.job.JobException;
import org.xwiki.job.JobExecutor;
import org.xwiki.job.Request;
import org.xwiki.job.event.JobFinishedEvent;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.test.LogLevel;
import org.xwiki.test.junit5.LogCaptureExtension;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.job.JobRequestContext;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link AntiSpamUpgradeListener}.
 *
 * @version $Id$
 */
@ComponentTest
class AntiSpamUpgradeListenerTest
{
    private static final String UI_ID = "org.xwiki.contrib:application-antispam-ui";

    private static final String INSTALL = "install";

    private static final DocumentReference ADMIN_REFERENCE = new DocumentReference("xwiki", "XWiki", "Admin");

    @InjectMockComponents
    private AntiSpamUpgradeListener listener;

    @MockComponent
    private InstalledExtensionRepository installedExtensionRepository;

    @MockComponent
    private JobExecutor jobExecutor;

    @MockComponent
    private Provider<XWikiContext> xcontextProvider;

    @RegisterExtension
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.ERROR);

    @BeforeEach
    void setUp()
    {
        XWikiContext xcontext = mock(XWikiContext.class);
        when(xcontext.getWikiId()).thenReturn("xwiki");
        when(xcontext.getUserReference()).thenReturn(ADMIN_REFERENCE);
        when(this.xcontextProvider.get()).thenReturn(xcontext);
    }

    @Test
    void onEventMigratesOnceTheVersionWithTheCodeSpaceIsInstalled() throws Exception
    {
        install("1.14");

        finishJob(INSTALL, new InstallRequest());

        // The migration saves the moved pages as the user who installed the application.
        verify(this.jobExecutor).execute(eq(CodeSpaceMigrationJob.JOB_TYPE),
            argThat(request -> ADMIN_REFERENCE.equals(
                ((JobRequestContext) request.getProperty(JobRequestContext.KEY)).getUserReference())));
    }

    @Test
    void onEventDoesNothingWhileTheOldVersionIsInstalled() throws Exception
    {
        install("1.13");

        finishJob(INSTALL, new InstallRequest());

        verify(this.jobExecutor, never()).execute(anyString(), any());
    }

    @Test
    void onEventDoesNothingWhenTheApplicationIsNotInstalled() throws Exception
    {
        finishJob(INSTALL, new InstallRequest());

        verify(this.jobExecutor, never()).execute(anyString(), any());
    }

    @Test
    void onEventDoesNothingAtTheEndOfOtherJobs() throws Exception
    {
        install("1.14");

        finishJob("uninstall", new UninstallRequest());
        // The job computing the plan of an install doesn't install anything.
        finishJob("installplan", new InstallRequest());

        verify(this.jobExecutor, never()).execute(anyString(), any());
    }

    @Test
    void onEventLogsWhenTheMigrationCantStart() throws Exception
    {
        install("1.14");
        when(this.jobExecutor.execute(eq(CodeSpaceMigrationJob.JOB_TYPE), any()))
            .thenThrow(new JobException("error"));

        finishJob(INSTALL, new InstallRequest());

        assertEquals("Failed to move the pages of the AntiSpam application to the AntiSpam.Code space",
            this.logCapture.getMessage(0));
    }

    private void install(String version)
    {
        InstalledExtension extension = mock(InstalledExtension.class);
        when(extension.getId()).thenReturn(new ExtensionId(UI_ID, version));
        when(this.installedExtensionRepository.getInstalledExtension(UI_ID, "wiki:xwiki")).thenReturn(extension);
    }

    private void finishJob(String jobType, Request request)
    {
        this.listener.onEvent(new JobFinishedEvent(List.of("extension", "provision"), jobType, request), null, null);
    }
}
