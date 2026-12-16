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

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import javax.inject.Provider;

import org.junit.jupiter.api.Test;
import org.xwiki.contrib.antispam.SpamCheckerProtectionManager;
import org.xwiki.contrib.antispam.SpamLogEntry;
import org.xwiki.model.internal.reference.DefaultStringEntityReferenceSerializer;
import org.xwiki.model.internal.reference.DefaultSymbolScheme;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.test.annotation.ComponentList;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.doc.XWikiAttachment;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;
import com.xpn.xwiki.objects.StringProperty;
import com.xpn.xwiki.objects.classes.BaseClass;
import com.xpn.xwiki.objects.classes.PasswordClass;
import com.xpn.xwiki.objects.classes.PropertyClass;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link DefaultDocumentSpamDetector}.
 *
 * @version $Id$
 */
@ComponentTest
@ComponentList({ DefaultStringEntityReferenceSerializer.class, DefaultSymbolScheme.class, SimpleSpamChecker.class })
class DefaultDocumentSpamDetectorTest
{
    private static final DocumentReference PAGE_REFERENCE = new DocumentReference("xwiki", "Main", "Page");

    private static final DocumentReference AUTHOR_REFERENCE = new DocumentReference("xwiki", "XWiki", "Author");

    @InjectMockComponents
    private DefaultDocumentSpamDetector detector;

    @MockComponent
    private SpamCheckerModel model;

    @MockComponent
    private SpamCheckerProtectionManager protectionManager;

    @MockComponent
    private Provider<XWikiContext> contextProvider;

    @MockComponent
    private DocumentChangeHistory history;

    @Test
    void isCheckedWithExcludedSpace()
    {
        when(this.model.getExcludes()).thenReturn(List.of("xwiki:Sandbox", "xwiki:Main.Contact"));

        assertFalse(this.detector.isChecked(new DocumentReference("xwiki", "Sandbox", "Page")));
        // A line without wildcard only excludes the pages of that exact space.
        assertTrue(this.detector.isChecked(new DocumentReference("xwiki", List.of("Sandbox", "Sub"), "Page")));
        assertTrue(this.detector.isChecked(new DocumentReference("other", "Sandbox", "Page")));
        // A single page.
        assertFalse(this.detector.isChecked(new DocumentReference("xwiki", "Main", "Contact")));
        assertTrue(this.detector.isChecked(new DocumentReference("xwiki", "Main", "Contacts")));
    }

    @Test
    void isCheckedWithWildcardsAndEscapedCharacters()
    {
        when(this.model.getExcludes()).thenReturn(List.of("*:Sandbox.*"));

        assertFalse(this.detector.isChecked(new DocumentReference("dev", "Sandbox", "Page")));
        // A wildcard doesn't match half of an escaped character, which would let anyone create excluded pages.
        assertTrue(this.detector.isChecked(new DocumentReference("xwiki", "a:Sandbox", "WebHome")));
        assertTrue(this.detector.isChecked(new DocumentReference("xwiki", "a\\", "Sandbox.Page")));
    }

    @Test
    void isCheckedWithWildcards()
    {
        when(this.model.getExcludes())
            .thenReturn(List.of("playground*:*", "xwiki:Blog.*", "xwiki:Main.Test*", "xwiki:a.b*"));

        // Whole wikis.
        assertFalse(this.detector.isChecked(new DocumentReference("playground2", "Space", "Page")));
        // A space and its subspaces.
        assertFalse(this.detector.isChecked(new DocumentReference("xwiki", "Blog", "Post")));
        assertFalse(this.detector.isChecked(new DocumentReference("xwiki", List.of("Blog", "2026"), "Post")));
        // Pages.
        assertFalse(this.detector.isChecked(new DocumentReference("xwiki", "Main", "TestPage")));
        assertTrue(this.detector.isChecked(new DocumentReference("xwiki", "Main", "WebHome")));
        assertTrue(this.detector.isChecked(new DocumentReference("xwiki", "Blogs", "Post")));
        // The other characters are matched literally, e.g. the dot of a page reference.
        assertTrue(this.detector.isChecked(new DocumentReference("xwiki", "aXb", "Page")));
    }

    @Test
    void isCheckedForTheApplicationPages()
    {
        assertFalse(this.detector.isChecked(new DocumentReference("xwiki", List.of("AntiSpam", "Code"), "Keywords")));
        assertTrue(this.detector.isChecked(new DocumentReference("xwiki", List.of("AntiSpam", "Other"), "Page")));
    }

    @Test
    void matchKeywordsOnlyMatchesWhatUsersWrite() throws Exception
    {
        XWikiDocument document = mockDocument();
        when(document.getDocumentReference()).thenReturn(new DocumentReference("xwiki", "Offers", "WebHome"));
        when(document.getTitle()).thenReturn("Free casino");
        when(document.getContent()).thenReturn("Nothing to see here.");
        XWikiAttachment attachment = mock(XWikiAttachment.class);
        when(attachment.getFilename()).thenReturn("pills.png");
        when(document.getAttachmentList()).thenReturn(List.of(attachment));
        BaseObject comment = mock(BaseObject.class);
        BaseClass commentClass = mock(BaseClass.class);
        when(comment.getXClass(any())).thenReturn(commentClass);
        StringProperty commentText = new StringProperty();
        commentText.setName("comment");
        commentText.setValue("Visit my  lottery\nsite");
        StringProperty password = new StringProperty();
        password.setName("password");
        password.setValue("hash:SHA-512:lottery");
        when(commentClass.get("password")).thenReturn(new PasswordClass());
        when(comment.getFieldList()).thenReturn(List.of(commentText, password));
        when(document.getXObjects()).thenReturn(Map.of(new DocumentReference("xwiki", "XWiki", "XWikiComments"),
            Arrays.asList(null, comment)));
        // The XML serialization of the document holds technical words that users don't write.
        when(document.toXML(anyBoolean(), anyBoolean(), anyBoolean(), anyBoolean(), any()))
            .thenReturn("<xwikidoc><name>WebHome</name><property type=\"String\">casino</property></xwikidoc>");

        Map<String, String> expected = new LinkedHashMap<>();
        // The matched text is displayed without the texts around it, e.g. the content after the title.
        expected.put("casino", "Free casino");
        expected.put("pills", "pills.png");
        expected.put("lottery", "Visit my lottery site");
        assertEquals(expected,
            this.detector.matchKeywords(document, List.of("casino", "pills", "lottery", "String", "xwikidoc")));
    }

    @Test
    void matchKeywordsMatchesTheTextsOfTheXClassAndOfTheAttachments() throws Exception
    {
        XWikiDocument document = mockDocument();
        when(document.getDocumentReference()).thenReturn(new DocumentReference("xwiki", "Main", "Page"));
        XWikiAttachment attachment = mock(XWikiAttachment.class);
        when(attachment.getFilename()).thenReturn("image.png");
        when(attachment.getComment()).thenReturn("Cheap watches");
        when(document.getAttachmentList()).thenReturn(List.of(attachment));
        BaseClass xclass = new BaseClass();
        xclass.addTextField("dealField", "Casino deals", 30);
        ((PropertyClass) xclass.get("dealField")).setHint("Best pills");
        xclass.addStaticListField("choiceField", "Pick one", "lottery|poker");
        when(document.getXClass()).thenReturn(xclass);

        Map<String, String> expected = new LinkedHashMap<>();
        expected.put("watches", "Cheap watches");
        expected.put("Casino", "Casino deals");
        expected.put("pills", "Best pills");
        expected.put("lottery", "lottery|poker");
        // The names and the types of the properties are not written by users.
        assertEquals(expected, this.detector.matchKeywords(document,
            List.of("watches", "casino", "pills", "lottery", "dealfield", "choicefield", "String")));
    }

    @Test
    void matchKeywordsDisplaysTheTextOfTheLastMatch() throws Exception
    {
        XWikiDocument document = mockDocument();
        when(document.getDocumentReference()).thenReturn(new DocumentReference("xwiki", "Main", "Offer"));
        when(document.getTitle()).thenReturn("Free casino");
        when(document.getContent()).thenReturn("Play at the casino now");

        // The excerpt is taken around the last match, in the content.
        assertEquals(Map.of("casino", "Play at the casino now"),
            this.detector.matchKeywords(document, List.of("casino")));
    }

    @Test
    void matchKeywordsStopsAtTheEndOfEachText() throws Exception
    {
        XWikiDocument document = mockDocument();
        when(document.getDocumentReference()).thenReturn(new DocumentReference("xwiki", "Main", "Offer"));
        when(document.getTitle()).thenReturn("Call the hotline now!");
        when(document.getContent()).thenReturn("Nothing to see here.");

        assertEquals(Map.of("hotline now!", "Call the hotline now!"),
            this.detector.matchKeywords(document, List.of("hotline.*")));
    }

    @Test
    void detectOnlyComparesWithThePreviousVersionWhenSaving() throws Exception
    {
        DocumentReference documentReference = new DocumentReference("xwiki", "Main", "Page");
        DocumentReference authorReference = new DocumentReference("xwiki", "XWiki", "Author");
        when(this.model.getSpamKeywords()).thenReturn(List.of("hotline"));
        XWikiDocument document = mockDocument();
        when(document.getDocumentReference()).thenReturn(documentReference);
        when(document.getContent()).thenReturn("Call the hotline.");
        // A loaded page has an original document, even when it's not being saved.
        XWikiDocument previousDocument = mockDocument();
        when(previousDocument.getDocumentReference()).thenReturn(documentReference);
        when(previousDocument.getContent()).thenReturn("Call the hotline!");
        when(document.getOriginalDocument()).thenReturn(previousDocument);

        // A scan checks the whole page.
        SpamLogEntry entry = this.detector.detect(document, authorReference, null, SpamLogEntry.Source.SCAN);
        assertEquals(SpamLogEntry.Reason.KEYWORDS, entry.getReason());
        assertEquals(Map.of("hotline", "Call the hotline."), entry.getMatchedContent());
        // A save only checks what it adds.
        assertNull(this.detector.detect(document, authorReference, null, SpamLogEntry.Source.SAVE));
    }

    @Test
    void detectTellsWhetherTheLastChangeAddedTheSpamWhenScanning() throws Exception
    {
        when(this.model.getSpamKeywords()).thenReturn(List.of("hotline"));
        XWikiDocument document = mockPage("Call the hotline. Opening hours: 9 to 5.");
        XWikiDocument previousDocument = mockPage("Call the hotline.");
        when(this.history.getVersionBeforeLastChange(document)).thenReturn(previousDocument);

        // The last author only added the opening hours to a page already holding the spam.
        SpamLogEntry entry = this.detector.detect(document, AUTHOR_REFERENCE, null, SpamLogEntry.Source.SCAN);
        assertEquals(Map.of("hotline", "Call the hotline. Opening hours: 9 to 5."), entry.getMatchedContent());
        assertTrue(entry.isAddedEarlier());

        // The last author added the spam.
        when(previousDocument.getContent()).thenReturn("Opening hours: 9 to 5.");
        assertFalse(this.detector.detect(document, AUTHOR_REFERENCE, null, SpamLogEntry.Source.SCAN).isAddedEarlier());

        // The last author saved all the versions of the page, or its history cannot be loaded.
        when(this.history.getVersionBeforeLastChange(document)).thenReturn(null);
        assertFalse(this.detector.detect(document, AUTHOR_REFERENCE, null, SpamLogEntry.Source.SCAN).isAddedEarlier());
    }

    @Test
    void detectOnlyLooksAtTheHistoryOfThePagesHoldingSpamWhenScanning() throws Exception
    {
        when(this.model.getSpamKeywords()).thenReturn(List.of("hotline"));
        XWikiDocument document = mockPage("Opening hours: 9 to 5.");

        assertNull(this.detector.detect(document, AUTHOR_REFERENCE, null, SpamLogEntry.Source.SCAN));

        // A save only checks what it adds, compared with the page being saved over.
        when(document.getContent()).thenReturn("Call the hotline.");
        assertNotNull(this.detector.detect(document, AUTHOR_REFERENCE, null, SpamLogEntry.Source.SAVE));
        verifyNoInteractions(this.history);
    }

    private XWikiDocument mockPage(String content)
    {
        XWikiDocument document = mockDocument();
        when(document.getDocumentReference()).thenReturn(PAGE_REFERENCE);
        when(document.getContent()).thenReturn(content);
        return document;
    }

    private XWikiDocument mockDocument()
    {
        XWikiDocument document = mock(XWikiDocument.class);
        when(document.getXClass()).thenReturn(new BaseClass());
        return document;
    }
}
