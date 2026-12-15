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

import java.io.StringReader;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.apache.commons.lang3.StringUtils;
import org.apache.commons.lang3.reflect.FieldUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.xwiki.contrib.antispam.SpamCheckerProtectionManager;
import org.xwiki.contrib.antispam.SpamCheckerResult;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.test.LogLevel;
import org.xwiki.test.junit5.LogCaptureExtension;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link SimpleSpamChecker}.
 *
 * @version $Id$
 */
@ComponentTest
class SimpleSpamCheckerTest
{
    /**
     * Content on which the {@code a.*z} keyword regex takes a time quadratic in the content length to evaluate.
     */
    private static final String SLOW_CONTENT = StringUtils.repeat('a', 200000);

    private static final DocumentReference AUTHOR_REFERENCE = new DocumentReference("wiki", "XWiki", "Author");

    private static final DocumentReference DOCUMENT_REFERENCE = new DocumentReference("wiki", "Space", "Page");

    @RegisterExtension
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.WARN);

    @InjectMockComponents
    private SimpleSpamChecker spamChecker;

    @MockComponent
    private SpamCheckerModel model;

    @MockComponent
    private SpamCheckerProtectionManager protectionManager;

    @Test
    void isSpam() throws Exception
    {
        // Note: we test the ability to use regex symbols in the spam keywords.
        String content = "test spam1 xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx spammer2";
        when(this.model.getSpamKeywords()).thenReturn(Arrays.asList("spam1", "spam...2", "spam3"));

        Map<String, Object> parameters = new HashMap<>();
        DocumentReference authorReference = new DocumentReference("wiki", "XWiki", "Author1");
        parameters.put("authorReference", authorReference);
        DocumentReference documentReference = new DocumentReference("wiki", "Space", "Page");
        parameters.put("documentReference", documentReference);

        SpamCheckerResult result = this.spamChecker.isSpam(new StringReader(content), parameters);

        assertTrue(result.isSpam());
        assertEquals(2, result.getMatchedContent().size());
        assertEquals("test spam1 xxxxxxxxxxxxxxxxxxxxxxxxxxxxx", result.getMatchedContent().get("spam1"));
        assertEquals("xxxxxxxxxxxxxxxxxxxxxxxxxxxxx spammer2", result.getMatchedContent().get("spammer2"));

    }

    @Test
    void isSpamWhenSpammerIP() throws Exception
    {
        when(this.model.getSpamAddresses()).thenReturn(List.of("203.0.113.1"));

        SpamCheckerResult result =
            this.spamChecker.isSpam(new StringReader("no spam keyword"), ipParameters("203.0.113.1"));

        assertTrue(result.isSpam());
        assertTrue(result.getMatchedContent().isEmpty());
    }

    @Test
    void isSpamWhenSpammerIPAndProtectedUser() throws Exception
    {
        when(this.model.getSpamAddresses()).thenReturn(List.of("203.0.113.1"));
        when(this.model.getSpamKeywords()).thenReturn(List.of("casino"));
        Map<String, Object> parameters = ipParameters("203.0.113.1");
        when(this.protectionManager.isProtectedUser(AUTHOR_REFERENCE, DOCUMENT_REFERENCE)).thenReturn(true);

        assertFalse(this.spamChecker.isSpam(new StringReader("no spam keyword"), parameters).isSpam());
        // A protected user is still checked against the spam keywords.
        assertTrue(this.spamChecker.isSpam(new StringReader("online casino"), parameters).isSpam());
    }

    @Test
    void isSpamWhenNotSpammerIP() throws Exception
    {
        when(this.model.getSpamAddresses()).thenReturn(List.of("203.0.113.1"));

        assertFalse(
            this.spamChecker.isSpam(new StringReader("no spam keyword"), ipParameters("203.0.113.2")).isSpam());
        // The rights and groups of the author are only checked for a spammer IP address.
        verify(this.protectionManager, never()).isProtectedUser(any(), any());
    }

    @Test
    void isSpamWithWholeWordsIgnoresKeywordsInsideWords() throws Exception
    {
        when(this.model.isKeywordWholeWordMatching()).thenReturn(true);
        when(this.model.getSpamKeywords()).thenReturn(Arrays.asList("player ru", "tefl"));

        SpamCheckerResult result = this.spamChecker.isSpam(
            new StringReader("the displayer runs with the rights of the page, see deleteFlamingo"), new HashMap<>());

        assertFalse(result.isSpam());
    }

    @Test
    void isSpamWithWholeWords() throws Exception
    {
        when(this.model.isKeywordWholeWordMatching()).thenReturn(true);
        when(this.model.getSpamKeywords()).thenReturn(Arrays.asList("online casino", "hotlin.*", "<script", "\\w*bet"));

        SpamCheckerResult result = this.spamChecker.isSpam(new StringReader("""
            Best ONLINE Casino!
            x<script> fun88bet
            <name>spam-hotline</name>"""), new HashMap<>());

        assertTrue(result.isSpam());
        assertEquals(Arrays.asList("ONLINE Casino", "<script", "fun88bet", "hotline</name>"),
            new ArrayList<>(result.getMatchedContent().keySet()));
    }

    @Test
    void isSpamWithKeywordsToTest() throws Exception
    {
        when(this.model.getSpamKeywords()).thenReturn(Arrays.asList("casino"));
        when(this.model.isKeywordWholeWordMatching()).thenReturn(true);
        Map<String, Object> parameters = new HashMap<>();
        parameters.put("keywords", Arrays.asList("hotline"));

        SpamCheckerResult result = this.spamChecker.isSpam(new StringReader("casino hotline"), parameters);

        // The keywords to test replace the configured ones.
        assertEquals(Arrays.asList("hotline"), new ArrayList<>(result.getMatchedContent().keySet()));
    }

    @Test
    void isSpamWithPreviousContentOnlyConsidersTheKeywordsAdded() throws Exception
    {
        when(this.model.getSpamKeywords()).thenReturn(Arrays.asList("casino", "hotline"));
        Map<String, Object> parameters = new HashMap<>();
        // The spam already there (e.g. saved before the keywords were added) isn't the doing of the change author.
        parameters.put("previousContent", "Casino hotline");

        assertFalse(this.spamChecker.isSpam(new StringReader("Casino hotline, typo fixed"), parameters).isSpam());

        SpamCheckerResult result =
            this.spamChecker.isSpam(new StringReader("Casino hotline, and another casino"), parameters);

        assertTrue(result.isSpam());
        // Only the keyword matching more times than before: all its occurrences are listed, whatever their case.
        assertEquals(Set.of("Casino", "casino"), result.getMatchedContent().keySet());
    }

    @Test
    void isSpamWithoutWholeWordsMatchesInsideWords() throws Exception
    {
        when(this.model.getSpamKeywords()).thenReturn(Arrays.asList("player ru"));

        SpamCheckerResult result =
            this.spamChecker.isSpam(new StringReader("the displayer runs"), new HashMap<>());

        assertEquals(Arrays.asList("player ru"), new ArrayList<>(result.getMatchedContent().keySet()));
    }

    @Test
    void isSpamWhenMatchingTakesTooLong() throws Exception
    {
        FieldUtils.writeField(this.spamChecker, "matchTimeout", 100L, true);
        when(this.model.getSpamKeywords()).thenReturn(Arrays.asList("spam1", "a.*z"));

        Map<String, Object> parameters = new HashMap<>();
        parameters.put("documentReference", new DocumentReference("wiki", "Space", "Page"));

        SpamCheckerResult result = assertTimeoutPreemptively(Duration.ofSeconds(10),
            () -> this.spamChecker.isSpam(new StringReader(SLOW_CONTENT), parameters));

        assertFalse(result.isSpam());
        assertEquals(1, this.logCapture.size());
        assertEquals("Stopped looking for spam keywords in the content of [wiki:Space.Page] after [100] ms. Only the "
            + "keywords found before that have been considered. Please verify if the content contains spam manually.",
            this.logCapture.getMessage(0));
    }

    @Test
    void isSpamWhenMatchingTakesTooLongAfterAMatch() throws Exception
    {
        FieldUtils.writeField(this.spamChecker, "matchTimeout", 100L, true);
        when(this.model.getSpamKeywords()).thenReturn(Arrays.asList("spam1", "a.*z"));

        Map<String, Object> parameters = new HashMap<>();
        DocumentReference authorReference = new DocumentReference("wiki", "XWiki", "Author1");
        parameters.put("authorReference", authorReference);
        DocumentReference documentReference = new DocumentReference("wiki", "Space", "Page");
        parameters.put("documentReference", documentReference);

        SpamCheckerResult result = assertTimeoutPreemptively(Duration.ofSeconds(10),
            () -> this.spamChecker.isSpam(new StringReader("spam1 " + SLOW_CONTENT), parameters));

        assertTrue(result.isSpam());
        assertEquals(1, result.getMatchedContent().size());
        assertEquals("spam1 " + StringUtils.repeat('a', 29), result.getMatchedContent().get("spam1"));
        assertEquals(1, this.logCapture.size());
        assertTrue(this.logCapture.getMessage(0).startsWith("Stopped looking for spam keywords"));
    }

    @Test
    void isSpamWhenMatchingThePreviousContentTakesTooLong() throws Exception
    {
        FieldUtils.writeField(this.spamChecker, "matchTimeout", 100L, true);
        when(this.model.getSpamKeywords()).thenReturn(Arrays.asList("spam1", "a.*z"));

        Map<String, Object> parameters = new HashMap<>();
        parameters.put("documentReference", new DocumentReference("wiki", "Space", "Page"));
        // The keyword may have been there already: the author of the change isn't blamed for it.
        parameters.put("previousContent", SLOW_CONTENT + " spam1");

        SpamCheckerResult result = assertTimeoutPreemptively(Duration.ofSeconds(10),
            () -> this.spamChecker.isSpam(new StringReader("spam1 and more"), parameters));

        assertFalse(result.isSpam());
        assertEquals(1, this.logCapture.size());
        assertTrue(this.logCapture.getMessage(0).startsWith("Stopped looking for spam keywords"));
    }

    private Map<String, Object> ipParameters(String ip)
    {
        Map<String, Object> parameters = new HashMap<>();
        parameters.put("ip", ip);
        parameters.put("authorReference", AUTHOR_REFERENCE);
        parameters.put("documentReference", DOCUMENT_REFERENCE);
        return parameters;
    }
}
