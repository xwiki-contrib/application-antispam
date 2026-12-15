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

import jakarta.inject.Named;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.LocalDocumentReference;
import org.xwiki.model.reference.SpaceReference;
import org.xwiki.query.Query;
import org.xwiki.query.QueryManager;
import org.xwiki.test.LogLevel;
import org.xwiki.test.junit5.LogCaptureExtension;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;
import org.xwiki.user.UserReference;
import org.xwiki.user.UserReferenceResolver;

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
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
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

    @MockComponent
    @Named("document")
    private UserReferenceResolver<DocumentReference> userReferenceResolver;

    private UserReference installingUser;

    @RegisterExtension
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.INFO);

    private XWikiContext xcontext;

    private XWiki xwiki;

    @BeforeEach
    void setUp() throws Exception
    {
        this.xcontext = this.oldcore.getXWikiContext();
        this.xwiki = this.oldcore.getSpyXWiki();
        DocumentReference adminReference = new DocumentReference("xwiki", "XWiki", "Admin");
        this.xcontext.setUserReference(adminReference);
        this.installingUser = mock(UserReference.class);
        when(this.userReferenceResolver.resolve(adminReference)).thenReturn(this.installingUser);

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
        // The move is attributed to the user who installed the application.
        assertSame(this.installingUser, moved.getAuthors().getOriginalMetadataAuthor());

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
    void migrateUpdatesTheInstructionsOfThePreviousVersion() throws Exception
    {
        XWikiDocument installedExcludes = new XWikiDocument(new DocumentReference("Excludes", CODE_SPACE));
        installedExcludes.setContent("# The pages not checked for spam:\n#   xwiki:Sandbox\nxwiki:Default");
        this.xwiki.saveDocument(installedExcludes, this.xcontext);
        XWikiDocument oldExcludes = new XWikiDocument(new DocumentReference("Excludes", OLD_SPACE));
        oldExcludes.setContent("""
            # List of full references of spaces to excludes during spam checking.\r
            # Example: \r
            #   wiki:space\r
            xwiki:Sandbox\r
              xwiki:Playground""");
        this.xwiki.saveDocument(oldExcludes, this.xcontext);

        XWikiDocument installedKeywords = new XWikiDocument(new DocumentReference("Keywords", CODE_SPACE));
        installedKeywords.setContent("# New instructions\ncasino");
        this.xwiki.saveDocument(installedKeywords, this.xcontext);
        // Instructions modified by the administrators are kept.
        XWikiDocument oldKeywords = new XWikiDocument(new DocumentReference("Keywords", OLD_SPACE));
        oldKeywords.setContent("""
            # Add keywords/sentences that should be considered as spam content (one per line).
            # Our own instructions
            #   avast.*phone support
            pills""");
        this.xwiki.saveDocument(oldKeywords, this.xcontext);

        this.migration.migrate();

        assertEquals("# The pages not checked for spam:\n#   xwiki:Sandbox\nxwiki:Sandbox\n  xwiki:Playground",
            this.xwiki.getDocument(installedExcludes.getDocumentReference(), this.xcontext).getContent());
        assertEquals(oldKeywords.getContent(),
            this.xwiki.getDocument(installedKeywords.getDocumentReference(), this.xcontext).getContent());
        assertEquals("Moved [xwiki:AntiSpam.Keywords] to [xwiki:AntiSpam.Code.Keywords]",
            this.logCapture.getMessage(0));
        assertEquals("Moved [xwiki:AntiSpam.Excludes] to [xwiki:AntiSpam.Code.Excludes]",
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

    @Test
    void migrateLeavesTheOldPageWhenTheNewOneWasEdited() throws Exception
    {
        XWikiDocument installed = new XWikiDocument(new DocumentReference("IPAddresses", CODE_SPACE));
        installed.setContent("10.0.0.1");
        this.xwiki.saveDocument(installed, this.xcontext);
        // The checks added a blocked IP address since the application was installed.
        XWikiDocument edited = this.xwiki.getDocument(installed.getDocumentReference(), this.xcontext).clone();
        edited.setContent("10.0.0.1\n10.0.0.2");
        this.xwiki.saveDocument(edited, this.xcontext);

        XWikiDocument old = new XWikiDocument(new DocumentReference("IPAddresses", OLD_SPACE));
        old.setContent("10.0.0.9");
        this.xwiki.saveDocument(old, this.xcontext);

        this.migration.migrate();

        assertEquals("10.0.0.1\n10.0.0.2",
            this.xwiki.getDocument(installed.getDocumentReference(), this.xcontext).getContent());
        assertEquals("10.0.0.9", this.xwiki.getDocument(old.getDocumentReference(), this.xcontext).getContent());
        assertEquals("[xwiki:AntiSpam.Code.IPAddresses] was edited since the application was installed: "
            + "[xwiki:AntiSpam.IPAddresses] is left where it is, its content has to be merged by hand if needed",
            this.logCapture.getMessage(0));
    }

    @Test
    void migrateLeavesTheOldConfigurationWhenTheNewOneWasEdited() throws Exception
    {
        DocumentReference newClass = new DocumentReference("AntiSpamConfigClass", CODE_SPACE);
        XWikiDocument installed = new XWikiDocument(new DocumentReference("AntiSpamConfig", CODE_SPACE));
        installed.newXObject(newClass, this.xcontext).setIntValue("active", 1);
        this.xwiki.saveDocument(installed, this.xcontext);
        XWikiDocument edited = this.xwiki.getDocument(installed.getDocumentReference(), this.xcontext).clone();
        edited.getXObject(newClass).setIntValue("matchWholeWords", 0);
        this.xwiki.saveDocument(edited, this.xcontext);

        XWikiDocument old = new XWikiDocument(new DocumentReference("AntiSpamConfig", OLD_SPACE));
        old.newXObject(new DocumentReference("AntiSpamConfigClass", OLD_SPACE), this.xcontext)
            .setIntValue("active", 0);
        this.xwiki.saveDocument(old, this.xcontext);

        this.migration.migrate();

        BaseObject config =
            this.xwiki.getDocument(installed.getDocumentReference(), this.xcontext).getXObject(newClass);
        assertEquals(1, config.getIntValue("active"));
        assertEquals(0, config.getIntValue("matchWholeWords"));
        assertTrue(this.xwiki.exists(old.getDocumentReference(), this.xcontext));
        assertEquals("[xwiki:AntiSpam.Code.AntiSpamConfig] was edited since the application was installed: "
            + "[xwiki:AntiSpam.AntiSpamConfig] is left where it is, its content has to be merged by hand if needed",
            this.logCapture.getMessage(0));
    }

    @Test
    void migrateFailsWhenAPageCantBeMoved() throws Exception
    {
        XWikiDocument old = new XWikiDocument(new DocumentReference("Keywords", OLD_SPACE));
        old.setContent("casino");
        this.xwiki.saveDocument(old, this.xcontext);
        doReturn(false).when(this.xwiki).renameDocument(any(DocumentReference.class), any(DocumentReference.class),
            anyBoolean(), anyList(), anyList(), any(XWikiContext.class));

        AntiSpamException exception = assertThrows(AntiSpamException.class, () -> this.migration.migrate());

        assertEquals("Failed to move [xwiki:AntiSpam.Keywords] to [xwiki:AntiSpam.Code.Keywords]",
            exception.getMessage());
        assertTrue(this.xwiki.exists(old.getDocumentReference(), this.xcontext));
    }

    @Test
    void isNeededWhileTheOldSpaceHoldsAListOrTheConfiguration() throws Exception
    {
        assertFalse(this.migration.isNeeded());

        XWikiDocument keywords = new XWikiDocument(new DocumentReference("Keywords-subwiki", OLD_SPACE));
        this.xwiki.saveDocument(keywords, this.xcontext);
        assertTrue(this.migration.isNeeded());

        this.xwiki.deleteDocument(keywords, this.xcontext);
        this.xwiki.saveDocument(new XWikiDocument(new DocumentReference("AntiSpamConfig", OLD_SPACE)), this.xcontext);
        assertTrue(this.migration.isNeeded());
    }
}
