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

import javax.inject.Named;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.suigeneris.jrcs.rcs.Version;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.DocumentReferenceResolver;
import org.xwiki.test.LogLevel;
import org.xwiki.test.junit5.LogCaptureExtension;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import com.xpn.xwiki.XWikiException;
import com.xpn.xwiki.doc.DocumentRevisionProvider;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.doc.XWikiDocumentArchive;
import com.xpn.xwiki.doc.rcs.XWikiRCSNodeId;
import com.xpn.xwiki.doc.rcs.XWikiRCSNodeInfo;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link DefaultDocumentChangeHistory}.
 *
 * @version $Id$
 */
@ComponentTest
class DefaultDocumentChangeHistoryTest
{
    private static final DocumentReference PAGE_REFERENCE = new DocumentReference("xwiki", "Main", "Page");

    @RegisterExtension
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.WARN);

    @InjectMockComponents
    private DefaultDocumentChangeHistory history;

    @MockComponent
    private DocumentRevisionProvider revisionProvider;

    @MockComponent
    @Named("user")
    private DocumentReferenceResolver<String> userReferenceResolver;

    private XWikiDocument document;

    private final List<XWikiRCSNodeInfo> versions = new ArrayList<>();

    @BeforeEach
    void setUp() throws Exception
    {
        this.document = mock(XWikiDocument.class);
        when(this.document.getDocumentReference()).thenReturn(PAGE_REFERENCE);
        XWikiDocumentArchive archive = mock(XWikiDocumentArchive.class);
        when(archive.getNodes()).thenReturn(this.versions);
        when(this.document.getDocumentArchive(any())).thenReturn(archive);
        when(this.userReferenceResolver.resolve(any()))
            .then(invocation -> new DocumentReference("xwiki", "XWiki", invocation.<String>getArgument(0)));
    }

    @Test
    void getVersionBeforeLastChangeSkipsTheConsecutiveVersionsOfTheLastAuthor() throws Exception
    {
        // A spammer saved their spam over a page of Alice, then fixed a typo with a minor edit. The versions are
        // ordered by their numbers, which the archive doesn't give in order.
        mockVersions("Spammer", "2.1", "Alice", "1.2", "Spammer", "2.2", "Alice", "1.1");
        XWikiDocument versionOfAlice = mock(XWikiDocument.class);
        when(this.revisionProvider.getRevision(this.document, "1.2")).thenReturn(versionOfAlice);

        assertSame(versionOfAlice, this.history.getVersionBeforeLastChange(this.document));
    }

    @Test
    void getVersionBeforeLastChangeOfAPageSavedByItsLastAuthorOnly() throws Exception
    {
        mockVersions("Spammer", "1.1", "Spammer", "2.1");

        assertNull(this.history.getVersionBeforeLastChange(this.document));
    }

    @Test
    void getVersionBeforeLastChangeWhenTheVersionCannotBeLoaded() throws Exception
    {
        mockVersions("Alice", "1.1", "Bob", "2.1");
        when(this.revisionProvider.getRevision(this.document, "1.1"))
            .thenThrow(new XWikiException(0, 0, "Broken archive"));

        assertNull(this.history.getVersionBeforeLastChange(this.document));
        assertEquals("Failed to load the history of [xwiki:Main.Page], to find the version before its last change: "
            + "[XWikiException: Error number 0 in 0: Broken archive].", this.logCapture.getMessage(0));
    }

    /**
     * @param authorsAndVersions the author and number of each version of the page, the last version of the page
     *            being the one with the highest number
     */
    private void mockVersions(String... authorsAndVersions)
    {
        Version lastVersion = null;
        String lastAuthor = null;
        for (int i = 0; i < authorsAndVersions.length; i += 2) {
            Version number = new Version(authorsAndVersions[i + 1]);
            XWikiRCSNodeInfo version = new XWikiRCSNodeInfo(new XWikiRCSNodeId(1, number));
            version.setAuthor(authorsAndVersions[i]);
            this.versions.add(version);
            if (lastVersion == null || number.compareVersions(lastVersion) > 0) {
                lastVersion = number;
                lastAuthor = authorsAndVersions[i];
            }
        }
        when(this.document.getRCSVersion()).thenReturn(lastVersion);
        when(this.document.getAuthorReference()).thenReturn(new DocumentReference("xwiki", "XWiki", lastAuthor));
    }
}
