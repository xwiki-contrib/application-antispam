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

import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.inject.Provider;
import jakarta.inject.Singleton;

import org.slf4j.Logger;
import org.xwiki.component.annotation.Component;
import org.xwiki.extension.InstalledExtension;
import org.xwiki.extension.job.InstallRequest;
import org.xwiki.extension.repository.InstalledExtensionRepository;
import org.xwiki.extension.version.VersionConstraint;
import org.xwiki.extension.version.internal.DefaultVersionConstraint;
import org.xwiki.job.DefaultRequest;
import org.xwiki.job.JobException;
import org.xwiki.job.JobExecutor;
import org.xwiki.job.event.JobFinishedEvent;
import org.xwiki.observation.AbstractEventListener;
import org.xwiki.observation.event.Event;

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.job.JobRequestContext;

/**
 * Moves the pages that versions older than 1.14 kept directly in the {@code AntiSpam} space to the
 * {@code AntiSpam.Code} space, once an install job has installed a version of the application using that space. It
 * only runs at the end of the install jobs, never while the application is used.
 * <p>
 * The migration can't run when the application is upgraded ({@code ExtensionUpgradedEvent}): the extension manager
 * loads the components of an upgraded JAR, this listener included, only at the end of the job.
 *
 * @version $Id$
 * @since 1.14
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

    private static final String MAIN_WIKI_NAMESPACE = "wiki:xwiki";

    /**
     * The versions that kept the pages directly in the {@code AntiSpam} space.
     */
    private static final VersionConstraint OLD_LAYOUT_VERSIONS = new DefaultVersionConstraint("(,1.14)");

    @Inject
    private Provider<InstalledExtensionRepository> installedExtensionRepositoryProvider;

    @Inject
    private Provider<JobExecutor> jobExecutorProvider;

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
            && jobFinishedEvent.getRequest() instanceof InstallRequest && isCodeLayoutInstalled())
        {
            DefaultRequest request = new DefaultRequest();
            request.setId(List.of("antispam", "codeSpaceMigration"));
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

    private boolean isCodeLayoutInstalled()
    {
        // The application only works on the main wiki, where it is installed, or on the root namespace.
        InstalledExtension extension =
            this.installedExtensionRepositoryProvider.get().getInstalledExtension(EXTENSION_ID, MAIN_WIKI_NAMESPACE);
        return extension != null && !OLD_LAYOUT_VERSIONS.containsVersion(extension.getId().getVersion());
    }
}
