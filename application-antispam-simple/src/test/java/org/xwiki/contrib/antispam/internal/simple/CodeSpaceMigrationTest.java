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

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.LocalDocumentReference;
import org.xwiki.model.reference.SpaceReference;
import org.xwiki.query.Query;
import org.xwiki.query.QueryManager;
import org.xwiki.test.LogLevel;
import org.xwiki.test.junit5.LogCaptureExtension;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import com.xpn.xwiki.XWiki;
import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;
import com.xpn.xwiki.test.MockitoOldcore;
import com.xpn.xwiki.test.junit5.mockito.InjectMockitoOldcore;
import com.xpn.xwiki.test.junit5.mockito.OldcoreTest;
import com.xpn.xwiki.test.reference.ReferenceComponentList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link CodeSpaceMigration}.
 *
 * @version $Id$
 */
@OldcoreTest
@ReferenceComponentList
class CodeSpaceMigrationTest
{
    private static final SpaceReference OLD_SPACE = new SpaceReference("xwiki", "AntiSpam");

    private static final SpaceReference CODE_SPACE = new SpaceReference("Code", OLD_SPACE);

    private static final LocalDocumentReference SHEET_BINDING_CLASS =
        new LocalDocumentReference("XWiki", "DocumentSheetBinding");

    @InjectMockitoOldcore
    private MockitoOldcore oldcore;

    @InjectMockComponents
    private CodeSpaceMigration migration;

    @MockComponent
    private QueryManager queryManager;

    @RegisterExtension
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.INFO);

    private XWikiContext xcontext;

    private XWiki xwiki;

    @BeforeEach
    void setUp() throws Exception
    {
        this.xcontext = this.oldcore.getXWikiContext();
        this.xwiki = this.oldcore.getSpyXWiki();

        Query query = mock(Query.class);
        when(this.queryManager.createQuery(anyString(), any())).thenReturn(query);
        when(query.execute()).thenReturn(List.of("Keywords-subwiki"));

        // The test store can't rename a document: copy it to the target and delete the source, as the database does.
        doAnswer(invocation -> {
            XWikiDocument source = this.xwiki.getDocument((DocumentReference) invocation.getArgument(0), this.xcontext);
            this.xwiki.saveDocument(source.duplicate(invocation.getArgument(1)), this.xcontext);
            this.xwiki.deleteDocument(source, this.xcontext);
            return true;
        }).when(this.xwiki).renameDocument(any(DocumentReference.class), any(DocumentReference.class), anyBoolean(),
            anyList(), anyList(), any(XWikiContext.class));
    }

    @Test
    void migrateMovesTheListsEditedByTheAdministrators() throws Exception
    {
        XWikiDocument installed = new XWikiDocument(new DocumentReference("Excludes", CODE_SPACE));
        installed.setTitle("Spaces Excluded from Spam Checking");
        installed.setContent("Sandbox");
        installed.setHidden(true);
        this.xwiki.saveDocument(installed, this.xcontext);

        XWikiDocument customized = new XWikiDocument(new DocumentReference("Excludes", OLD_SPACE));
        customized.setContent("Sandbox\nPlayground");
        BaseObject binding = customized.newXObject(SHEET_BINDING_CLASS, this.xcontext);
        binding.setStringValue("sheet", "AntiSpam.AntiSpamSheet");
        this.xwiki.saveDocument(customized, this.xcontext);

        XWikiDocument wikiKeywords = new XWikiDocument(new DocumentReference("Keywords-subwiki", OLD_SPACE));
        wikiKeywords.setContent("casino");
        this.xwiki.saveDocument(wikiKeywords, this.xcontext);

        this.migration.migrate();

        assertFalse(this.xwiki.exists(customized.getDocumentReference(), this.xcontext));
        XWikiDocument moved = this.xwiki.getDocument(installed.getDocumentReference(), this.xcontext);
        assertEquals("Sandbox\nPlayground", moved.getContent());
        assertEquals("Spaces Excluded from Spam Checking", moved.getTitle());
        assertTrue(moved.isHidden());
        assertEquals("AntiSpam.Code.AntiSpamSheet", moved.getXObject(SHEET_BINDING_CLASS).getStringValue("sheet"));

        assertFalse(this.xwiki.exists(wikiKeywords.getDocumentReference(), this.xcontext));
        XWikiDocument movedWikiKeywords =
            this.xwiki.getDocument(new DocumentReference("Keywords-subwiki", CODE_SPACE), this.xcontext);
        assertEquals("casino", movedWikiKeywords.getContent());
        assertTrue(movedWikiKeywords.isHidden());

        assertEquals("Moved [xwiki:AntiSpam.Excludes] to [xwiki:AntiSpam.Code.Excludes]",
            this.logCapture.getMessage(0));
        assertEquals("Moved [xwiki:AntiSpam.Keywords-subwiki] to [xwiki:AntiSpam.Code.Keywords-subwiki]",
            this.logCapture.getMessage(1));
    }

    @Test
    void migrateCopiesTheConfigurationValues() throws Exception
    {
        XWikiDocument installed = new XWikiDocument(new DocumentReference("AntiSpamConfig", CODE_SPACE));
        BaseObject installedConfig = installed.newXObject(new DocumentReference("AntiSpamConfigClass", CODE_SPACE),
            this.xcontext);
        installedConfig.setIntValue("active", 1);
        installedConfig.setIntValue("checkProfileLinks", 1);
        this.xwiki.saveDocument(installed, this.xcontext);

        XWikiDocument old = new XWikiDocument(new DocumentReference("AntiSpamConfig", OLD_SPACE));
        BaseObject oldConfig =
            old.newXObject(new DocumentReference("AntiSpamConfigClass", OLD_SPACE), this.xcontext);
        oldConfig.setIntValue("active", 0);
        oldConfig.setStringValue("xffHeaderIPPosition", "1");
        this.xwiki.saveDocument(old, this.xcontext);

        this.migration.migrate();

        assertFalse(this.xwiki.exists(old.getDocumentReference(), this.xcontext));
        BaseObject config = this.xwiki.getDocument(installed.getDocumentReference(), this.xcontext)
            .getXObject(new DocumentReference("AntiSpamConfigClass", CODE_SPACE));
        assertEquals(0, config.getIntValue("active"));
        assertEquals("1", config.getStringValue("xffHeaderIPPosition"));
        // The properties added by the new version keep their default value.
        assertEquals(1, config.getIntValue("checkProfileLinks"));

        assertEquals(
            "Copied the configuration of [xwiki:AntiSpam.AntiSpamConfig] to [xwiki:AntiSpam.Code.AntiSpamConfig]",
            this.logCapture.getMessage(0));
    }

    @Test
    void migrateKeepsThePagesAlreadyInTheCodeSpace() throws Exception
    {
        XWikiDocument keywords = new XWikiDocument(new DocumentReference("Keywords", CODE_SPACE));
        keywords.setContent("casino");
        this.xwiki.saveDocument(keywords, this.xcontext);
        String version = this.xwiki.getDocument(keywords.getDocumentReference(), this.xcontext).getVersion();

        this.migration.migrate();

        XWikiDocument unchanged = this.xwiki.getDocument(keywords.getDocumentReference(), this.xcontext);
        assertEquals("casino", unchanged.getContent());
        assertEquals(version, unchanged.getVersion());
    }
}
