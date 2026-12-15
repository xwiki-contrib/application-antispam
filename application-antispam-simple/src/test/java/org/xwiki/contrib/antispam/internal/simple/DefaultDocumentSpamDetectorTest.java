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

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import javax.inject.Named;
import javax.inject.Provider;

import org.junit.jupiter.api.Test;
import org.xwiki.contrib.antispam.SpamChecker;
import org.xwiki.contrib.antispam.SpamCheckerResult;
import org.xwiki.contrib.antispam.SpamLogEntry;
import org.xwiki.model.internal.reference.DefaultStringEntityReferenceSerializer;
import org.xwiki.model.internal.reference.DefaultSymbolScheme;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.test.annotation.ComponentList;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.doc.XWikiDocument;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link DefaultDocumentSpamDetector}.
 *
 * @version $Id$
 */
@ComponentTest
@ComponentList({ DefaultStringEntityReferenceSerializer.class, DefaultSymbolScheme.class })
class DefaultDocumentSpamDetectorTest
{
    @InjectMockComponents
    private DefaultDocumentSpamDetector detector;

    @MockComponent
    private SpamCheckerModel model;

    @MockComponent
    @Named("simple")
    private SpamChecker checker;

    @MockComponent
    private Provider<XWikiContext> contextProvider;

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
    void matchKeywordsDisplaysTheTextOfTheMatchedElement() throws Exception
    {
        XWikiDocument document = mock(XWikiDocument.class);
        when(document.toXML(anyBoolean(), anyBoolean(), anyBoolean(), anyBoolean(), any())).thenReturn("xml");
        Map<String, String> matches = new LinkedHashMap<>();
        matches.put("casino", "alse</hidden>\n<content>best casino &amp; more</content>\n<x>no</x>");
        // A regular expression matching across elements.
        matches.put("end</content>", "the end</content><x>no</x");
        when(this.checker.isSpam(any(), any())).thenReturn(new SpamCheckerResult(true, matches));

        Map<String, String> expected = new LinkedHashMap<>();
        expected.put("casino", "best casino & more");
        expected.put("end</content>", "the end no");
        assertEquals(expected, this.detector.matchKeywords(document, List.of("casino", "end</content>")));
    }

    @Test
    void detectOnlyComparesWithThePreviousVersionWhenSaving() throws Exception
    {
        DocumentReference documentReference = new DocumentReference("xwiki", "Main", "Page");
        DocumentReference authorReference = new DocumentReference("xwiki", "XWiki", "Author");
        XWikiDocument document = mock(XWikiDocument.class);
        when(document.getDocumentReference()).thenReturn(documentReference);
        when(document.toXML(anyBoolean(), anyBoolean(), anyBoolean(), anyBoolean(), any())).thenReturn("hotline");
        // A loaded page has an original document, even when it's not being saved.
        XWikiDocument previousDocument = mock(XWikiDocument.class);
        when(previousDocument.toXML(anyBoolean(), anyBoolean(), anyBoolean(), anyBoolean(), any()))
            .thenReturn("hotline");
        when(document.getOriginalDocument()).thenReturn(previousDocument);
        // The checker only reports the spam that the previous version doesn't have.
        when(this.checker.isSpam(any(), argThat(parameters -> parameters != null
            && !parameters.containsKey("previousContent")))).thenReturn(new SpamCheckerResult(true,
                Map.of("hotline", "hotline")));
        when(this.checker.isSpam(any(), argThat(parameters -> parameters != null
            && parameters.containsKey("previousContent")))).thenReturn(new SpamCheckerResult(false));

        // A scan checks the whole page.
        SpamLogEntry entry = this.detector.detect(document, authorReference, null, SpamLogEntry.Source.SCAN);
        assertEquals(SpamLogEntry.Reason.KEYWORDS, entry.getReason());
        // A save only checks what it adds.
        assertNull(this.detector.detect(document, authorReference, null, SpamLogEntry.Source.SAVE));
    }
}
