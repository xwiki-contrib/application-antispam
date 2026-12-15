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
import jakarta.inject.Provider;
import jakarta.inject.Singleton;

import org.slf4j.Logger;
import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.extension.InstalledExtension;
import org.xwiki.extension.job.InstallRequest;
import org.xwiki.extension.repository.InstalledExtensionRepository;
import org.xwiki.job.DefaultRequest;
import org.xwiki.job.Job;
import org.xwiki.job.JobException;
import org.xwiki.job.JobExecutor;
import org.xwiki.job.event.JobFinishedEvent;
import org.xwiki.observation.AbstractEventListener;
import org.xwiki.observation.event.Event;
import org.xwiki.wiki.descriptor.WikiDescriptorManager;

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.job.JobRequestContext;

/**
 * Moves the pages that versions older than 1.14.0 kept directly in the {@code AntiSpam} space to the
 * {@code AntiSpam.Code} space, at the end of the install job that installed or upgraded the application, also when
 * it came as the dependency of another extension, when the {@code AntiSpam} space still holds pages to move. Install
 * jobs that don't touch the application start nothing, and once the pages are moved the following upgrades start
 * nothing either.
 * <p>
 * The migration can't run when the application is upgraded ({@code ExtensionUpgradedEvent}): the extension manager
 * loads the components of an upgraded JAR, this listener included, only at the end of the job. Being in the JAR of
 * a version using the {@code AntiSpam.Code} space, this listener only receives the end of the jobs that installed
 * such a version.
 *
 * @version $Id$
 * @since 1.14.0
 */
@Component
@Named(AntiSpamUpgradeListener.NAME)
@Singleton
public class AntiSpamUpgradeListener extends AbstractEventListener
{
    /**
     * The name of the listener.
     */
    public static final String NAME = "AntiSpamUpgradeListener";

    private static final String EXTENSION_ID = "org.xwiki.contrib:application-antispam-ui";

    private static final String INSTALL_JOB_TYPE = "install";

    @Inject
    private Provider<InstalledExtensionRepository> installedExtensionRepositoryProvider;

    @Inject
    private Provider<JobExecutor> jobExecutorProvider;

    @Inject
    private Provider<CodeSpaceMigration> migrationProvider;

    @Inject
    private Provider<WikiDescriptorManager> wikiDescriptorManagerProvider;

    @Inject
    private Provider<XWikiContext> xcontextProvider;

    @Inject
    private Logger logger;

    /**
     * Listens to the end of the jobs.
     */
    public AntiSpamUpgradeListener()
    {
        super(NAME, new JobFinishedEvent());
    }

    @Override
    public void onEvent(Event event, Object source, Object data)
    {
        JobFinishedEvent jobFinishedEvent = (JobFinishedEvent) event;
        if (INSTALL_JOB_TYPE.equals(jobFinishedEvent.getJobType())
            && jobFinishedEvent.getRequest() instanceof InstallRequest installRequest && !installRequest.isRemote()
            && source instanceof Job job && isApplicationInstalledBy(job) && isMigrationNeeded())
        {
            DefaultRequest request = new DefaultRequest();
            request.setId(CodeSpaceMigrationJob.JOB_ID);
            // The moved pages are saved by the user who installed the application.
            JobRequestContext.set(request, this.xcontextProvider.get());
            try {
                this.jobExecutorProvider.get().execute(CodeSpaceMigrationJob.JOB_TYPE, request);
            } catch (JobException e) {
                this.logger.error("Failed to move the pages of the AntiSpam application to the AntiSpam.Code space",
                    e);
            }
        }
    }

    private boolean isMigrationNeeded()
    {
        // Running the migration with nothing to move would replace the log of the one that moved the pages, which
        // the home page displays.
        try {
            return this.migrationProvider.get().isNeeded();
        } catch (AntiSpamException e) {
            this.logger.error("Failed to check whether the pages of the AntiSpam application need to be moved", e);
            return false;
        }
    }

    private boolean isApplicationInstalledBy(Job job)
    {
        // The application only works on the main wiki, where it is installed, or on the root namespace.
        String namespace = "wiki:" + this.wikiDescriptorManagerProvider.get().getMainWikiId();
        InstalledExtension extension =
            this.installedExtensionRepositoryProvider.get().getInstalledExtension(EXTENSION_ID, namespace);
        if (extension == null) {
            return false;
        }
        // Installing or upgrading an extension, as a dependency too, resets its install date.
        var installDate = extension.getInstallDate(extension.getNamespaces() == null ? null : namespace);
        var jobStartDate = job.getStatus().getStartDate();
        return installDate != null && jobStartDate != null
            && !installDate.toInstant().isBefore(jobStartDate.toInstant());
    }
}
