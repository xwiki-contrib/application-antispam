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

import java.util.Date;
import java.util.List;

import jakarta.inject.Provider;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.extension.InstalledExtension;
import org.xwiki.extension.job.InstallRequest;
import org.xwiki.extension.job.UninstallRequest;
import org.xwiki.extension.repository.InstalledExtensionRepository;
import org.xwiki.job.Job;
import org.xwiki.job.JobException;
import org.xwiki.job.JobExecutor;
import org.xwiki.job.Request;
import org.xwiki.job.event.JobFinishedEvent;
import org.xwiki.job.event.status.JobStatus;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.test.LogLevel;
import org.xwiki.test.junit5.LogCaptureExtension;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;
import org.xwiki.wiki.descriptor.WikiDescriptorManager;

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

    private static final String MAIN_WIKI_NAMESPACE = "wiki:mainwiki";

    private static final DocumentReference ADMIN_REFERENCE = new DocumentReference("mainwiki", "XWiki", "Admin");

    private static final Date JOB_START = new Date(1000);

    @InjectMockComponents
    private AntiSpamUpgradeListener listener;

    @MockComponent
    private InstalledExtensionRepository installedExtensionRepository;

    @MockComponent
    private JobExecutor jobExecutor;

    @MockComponent
    private WikiDescriptorManager wikiDescriptorManager;

    @MockComponent
    private Provider<XWikiContext> xcontextProvider;

    @MockComponent
    private Provider<CodeSpaceMigration> migrationProvider;

    private CodeSpaceMigration migration;

    @RegisterExtension
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.ERROR);

    @BeforeEach
    void setUp()
    {
        when(this.wikiDescriptorManager.getMainWikiId()).thenReturn("mainwiki");
        XWikiContext xcontext = mock(XWikiContext.class);
        when(xcontext.getUserReference()).thenReturn(ADMIN_REFERENCE);
        when(this.xcontextProvider.get()).thenReturn(xcontext);
        this.migration = mock(CodeSpaceMigration.class);
        when(this.migrationProvider.get()).thenReturn(this.migration);
    }

    @Test
    void onEventMigratesAfterTheJobThatInstalledTheApplication() throws Exception
    {
        installedOnMainWikiAt(new Date(2000));

        finishJob(INSTALL, new InstallRequest());

        // The migration saves the moved pages as the user who installed the application.
        verify(this.jobExecutor).execute(eq(CodeSpaceMigrationJob.JOB_TYPE),
            argThat(request -> CodeSpaceMigrationJob.JOB_ID.equals(request.getId()) && ADMIN_REFERENCE.equals(
                ((JobRequestContext) request.getProperty(JobRequestContext.KEY)).getUserReference())));
    }

    @Test
    void onEventMigratesAfterTheJobThatInstalledTheApplicationOnTheRootNamespace() throws Exception
    {
        InstalledExtension extension = mock(InstalledExtension.class);
        // An extension installed on the root namespace has no namespace.
        when(extension.getNamespaces()).thenReturn(null);
        when(extension.getInstallDate(null)).thenReturn(new Date(2000));
        when(this.installedExtensionRepository.getInstalledExtension(UI_ID, MAIN_WIKI_NAMESPACE))
            .thenReturn(extension);
        when(this.migration.isNeeded()).thenReturn(true);

        finishJob(INSTALL, new InstallRequest());

        verify(this.jobExecutor).execute(eq(CodeSpaceMigrationJob.JOB_TYPE), any());
    }

    @Test
    void onEventDoesNothingAfterTheInstallOfAnotherExtension() throws Exception
    {
        // The application was installed before the job started: the job installed something else.
        installedOnMainWikiAt(new Date(500));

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
        installedOnMainWikiAt(new Date(2000));

        finishJob("uninstall", new UninstallRequest());
        // The job computing the plan of an install doesn't install anything.
        finishJob("installplan", new InstallRequest());
        // An install on another instance of the cluster is migrated by that instance.
        InstallRequest remoteRequest = new InstallRequest();
        remoteRequest.setRemote(true);
        finishJob(INSTALL, remoteRequest);

        verify(this.jobExecutor, never()).execute(anyString(), any());
    }

    @Test
    void onEventDoesNothingOnceThePagesAreMoved() throws Exception
    {
        installedOnMainWikiAt(new Date(2000));
        when(this.migration.isNeeded()).thenReturn(false);

        finishJob(INSTALL, new InstallRequest());

        // Starting it again would replace the log of the migration that moved the pages.
        verify(this.jobExecutor, never()).execute(anyString(), any());
    }

    @Test
    void onEventLogsWhenThePagesToMoveCantBeChecked() throws Exception
    {
        installedOnMainWikiAt(new Date(2000));
        when(this.migration.isNeeded()).thenThrow(new AntiSpamException("error"));

        finishJob(INSTALL, new InstallRequest());

        verify(this.jobExecutor, never()).execute(anyString(), any());
        assertEquals("Failed to check whether the pages of the AntiSpam application need to be moved",
            this.logCapture.getMessage(0));
    }

    @Test
    void onEventLogsWhenTheMigrationCantStart() throws Exception
    {
        installedOnMainWikiAt(new Date(2000));
        when(this.jobExecutor.execute(eq(CodeSpaceMigrationJob.JOB_TYPE), any()))
            .thenThrow(new JobException("error"));

        finishJob(INSTALL, new InstallRequest());

        assertEquals("Failed to move the pages of the AntiSpam application to the AntiSpam.Code space",
            this.logCapture.getMessage(0));
    }

    private void installedOnMainWikiAt(Date installDate) throws Exception
    {
        when(this.migration.isNeeded()).thenReturn(true);
        InstalledExtension extension = mock(InstalledExtension.class);
        when(extension.getNamespaces()).thenReturn(List.of(MAIN_WIKI_NAMESPACE));
        when(extension.getInstallDate(MAIN_WIKI_NAMESPACE)).thenReturn(installDate);
        when(this.installedExtensionRepository.getInstalledExtension(UI_ID, MAIN_WIKI_NAMESPACE))
            .thenReturn(extension);
    }

    private void finishJob(String jobType, Request request)
    {
        Job job = mock(Job.class);
        JobStatus status = mock(JobStatus.class);
        when(status.getStartDate()).thenReturn(JOB_START);
        when(job.getStatus()).thenReturn(status);
        this.listener.onEvent(new JobFinishedEvent(List.of("extension", "provision"), jobType, request), job, null);
    }
}
