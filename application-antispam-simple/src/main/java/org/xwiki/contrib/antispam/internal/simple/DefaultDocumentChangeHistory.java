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

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

import javax.inject.Inject;
import javax.inject.Named;
import javax.inject.Provider;
import javax.inject.Singleton;

import org.apache.commons.lang3.exception.ExceptionUtils;
import org.slf4j.Logger;
import org.suigeneris.jrcs.rcs.Version;
import org.xwiki.component.annotation.Component;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.DocumentReferenceResolver;

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.doc.DocumentRevisionProvider;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.doc.rcs.XWikiRCSNodeInfo;

/**
 * Default implementation of {@link DocumentChangeHistory}, reading the authors of the versions from the archive of
 * the page and loading only the version found.
 *
 * @version $Id$
 * @since 1.15.0
 */
@Component
@Singleton
public class DefaultDocumentChangeHistory implements DocumentChangeHistory
{
    @Inject
    private Provider<XWikiContext> contextProvider;

    @Inject
    private DocumentRevisionProvider revisionProvider;

    @Inject
    @Named("user")
    private DocumentReferenceResolver<String> userReferenceResolver;

    @Inject
    private Logger logger;

    @Override
    public XWikiDocument getVersionBeforeLastChange(XWikiDocument document)
    {
        try {
            Version lastVersion = document.getRCSVersion();
            DocumentReference lastAuthorReference = document.getAuthorReference();
            List<XWikiRCSNodeInfo> versions =
                new ArrayList<>(document.getDocumentArchive(this.contextProvider.get()).getNodes());
            // The latest versions first. Version#compareTo doesn't order the versions (nor does the compareTo of the
            // archive nodes, which relies on it): compareVersions does.
            versions.sort((first, second) -> second.getVersion().compareVersions(first.getVersion()));
            for (XWikiRCSNodeInfo version : versions) {
                if (version.getVersion().compareVersions(lastVersion) < 0
                    && !Objects.equals(lastAuthorReference, this.userReferenceResolver.resolve(version.getAuthor())))
                {
                    return this.revisionProvider.getRevision(document, version.getVersion().toString());
                }
            }
        } catch (Exception e) {
            this.logger.warn("Failed to load the history of [{}], to find the version before its last change: [{}].",
                document.getDocumentReference(), ExceptionUtils.getRootCauseMessage(e));
        }
        return null;
    }
}
