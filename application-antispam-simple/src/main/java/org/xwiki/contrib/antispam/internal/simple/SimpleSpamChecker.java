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

import java.io.Reader;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.inject.Inject;
import javax.inject.Named;
import javax.inject.Singleton;

import org.apache.commons.io.IOUtils;
import org.slf4j.Logger;
import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.contrib.antispam.SpamChecker;
import org.xwiki.contrib.antispam.SpamCheckerProtectionManager;
import org.xwiki.contrib.antispam.SpamCheckerResult;
import org.xwiki.model.reference.DocumentReference;

@Component
@Named("simple")
@Singleton
public class SimpleSpamChecker implements SpamChecker
{
    private static final String IP_PARAMETER = "ip";

    private static final String AUTHOR_PARAMETER = "authorReference";

    private static final String DOCUMENT_PARAMETER = "documentReference";

    /**
     * The parameter holding the spam keywords to look for instead of the configured ones (a list of regular
     * expressions), e.g. to test new keywords.
     */
    private static final String KEYWORDS_PARAMETER = "keywords";

    /**
     * The parameter holding the previous version of the content (a String), when the content checked is a change of
     * it: only the keywords that the change adds (that match more times than in the previous version) are spam, so
     * that the author of a change isn't held responsible for the spam that was already there.
     */
    private static final String PREVIOUS_CONTENT_PARAMETER = "previousContent";

    private static final int CONTEXT_SIZE = 30;

    private static final String WORD_CHARACTER = "[\\p{L}\\p{N}_]";

    /**
     * Matches a position that is not inside a word: either the previous or the next character is not a word character.
     */
    private static final String WORD_EDGE =
        String.format("(?:(?<!%s)|(?!%s))", WORD_CHARACTER, WORD_CHARACTER);

    /**
     * Maximum time spent looking for spam keywords in some content, in milliseconds.
     */
    private static final long DEFAULT_MATCH_TIMEOUT = 2000L;

    @Inject
    private SpamCheckerModel model;

    @Inject
    private SpamCheckerProtectionManager protectionManager;

    @Inject
    private Logger logger;

    private long matchTimeout = DEFAULT_MATCH_TIMEOUT;

    @Override
    public SpamCheckerResult isSpam(Reader content, Map<String, Object> parameters) throws AntiSpamException
    {
        // Step 1: Check for known IP addresses of spammers. Consider that all content created from a spammer IP is
        //         spam, except for protected users (guest, administrators, known users and groups): they aren't
        //         disabled when they save spam, and they often share an IP address with other users (same office
        //         network, same reverse proxy), so a spammer's IP address must not prevent them from working. For
        //         instance, XWiki saves some documents as guest at startup (e.g. the status of a scheduler job). They
        //         are still checked against the spam keywords below.
        DocumentReference authorReference = (DocumentReference) parameters.get(AUTHOR_PARAMETER);
        String ip = (String) parameters.get(IP_PARAMETER);
        DocumentReference documentReference = (DocumentReference) parameters.get(DOCUMENT_PARAMETER);
        if (ip != null && this.model.getSpamAddresses().contains(ip)
            && !this.protectionManager.isProtectedUser(authorReference, documentReference)) {
            return new SpamCheckerResult(true);
        }

        // Step 2: Check for known spam keywords in the passed content (which should include page name and page title)
        try {
            String contentAsString = IOUtils.toString(content);
            @SuppressWarnings("unchecked")
            List<String> keywords = parameters.containsKey(KEYWORDS_PARAMETER)
                ? (List<String>) parameters.get(KEYWORDS_PARAMETER) : this.model.getSpamKeywords();
            if (!keywords.isEmpty()) {
                Pattern pattern = compileKeywords(keywords, this.model.isKeywordWholeWordMatching());
                Map<String, String> matchedContent = new LinkedHashMap<>();
                Map<String, Integer> matchCounts = new HashMap<>();
                try {
                    findKeywords(pattern, contentAsString, matchedContent, matchCounts);
                } catch (MatchTimeoutException e) {
                    // Keep the keywords matched so far, if any, and consider the rest of the content as not spam,
                    // in the same way as content that cannot be checked because of an error.
                    logTimeout(parameters);
                }
                String previousContent = (String) parameters.get(PREVIOUS_CONTENT_PARAMETER);
                if (previousContent != null && !matchedContent.isEmpty()) {
                    keepAddedKeywords(pattern, previousContent, matchedContent, matchCounts, parameters);
                }
                if (!matchedContent.isEmpty()) {
                    return new SpamCheckerResult(true, matchedContent);
                }
            }
        } catch (Exception e) {
            throw new AntiSpamException("Error checking for spam keywords", e);
        }

        return new SpamCheckerResult(false);
    }

    /**
     * Keep only the keywords matching more times than in the previous content, i.e. the ones added to it.
     */
    private void keepAddedKeywords(Pattern pattern, String previousContent, Map<String, String> matchedContent,
        Map<String, Integer> matchCounts, Map<String, Object> parameters)
    {
        Map<String, Integer> previousCounts = new HashMap<>();
        try {
            findKeywords(pattern, previousContent, new LinkedHashMap<>(), previousCounts);
        } catch (MatchTimeoutException e) {
            // The keywords added cannot be told from the ones that were already there: don't blame the author of the
            // change for spam they may not have added.
            logTimeout(parameters);
            matchedContent.clear();
        }
        matchedContent.keySet().removeIf(match -> matchCounts.get(normalize(match))
            <= previousCounts.getOrDefault(normalize(match), 0));
    }

    private void logTimeout(Map<String, Object> parameters)
    {
        this.logger.warn("Stopped looking for spam keywords in the content of [{}] after [{}] ms. Only the keywords "
            + "found before that have been considered. Please verify if the content contains spam manually.",
            parameters.get(DOCUMENT_PARAMETER), this.matchTimeout);
    }

    /**
     * Compile the keywords into a single case-insensitive regex. A keyword with a different case is rarely another
     * word, and spammers vary the case of the words they use: keywords needing case-sensitivity can use the
     * {@code (?-i)} flag.
     *
     * @param keywords the keywords (regexes) to compile
     * @param wholeWords {@code true} to only match whole words: the text matching a keyword must not be preceded nor
     *        followed by a letter, digit or underscore, unless the matching text itself starts or ends with another
     *        character (e.g. {@code <script})
     * @return the compiled keywords
     */
    private Pattern compileKeywords(List<String> keywords, boolean wholeWords)
    {
        StringBuilder regex = new StringBuilder();
        for (String keyword : keywords) {
            if (!regex.isEmpty()) {
                regex.append('|');
            }
            if (wholeWords) {
                regex.append(WORD_EDGE).append("(?:").append(keyword).append(')').append(WORD_EDGE);
            } else {
                regex.append(keyword);
            }
        }
        return Pattern.compile(regex.toString(), Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
    }

    /**
     * Find the text matching the keywords in some content.
     *
     * @param matchedContent the text matching the keywords, with the content around its last occurrence, filled by
     *        this method
     * @param matchCounts the number of occurrences of each text matching the keywords, ignoring the case, filled by
     *        this method
     */
    private void findKeywords(Pattern pattern, String content, Map<String, String> matchedContent,
        Map<String, Integer> matchCounts)
    {
        // Bound the time spent matching since some keyword regexes can take a very long time to evaluate on some
        // content.
        Matcher matcher = pattern.matcher(new TimeBoundedCharSequence(content, this.matchTimeout));
        while (matcher.find()) {
            matchedContent.put(matcher.group(), extractContext(content, matcher.start(), matcher.end()));
            matchCounts.merge(normalize(matcher.group()), 1, Integer::sum);
        }
    }

    private String normalize(String match)
    {
        return match.toLowerCase(Locale.ROOT);
    }

    private String extractContext(String contentAsString, int start, int end)
    {
        int minStart = start - CONTEXT_SIZE;
        if (minStart < 0) {
            minStart = 0;
        }
        int maxEnd = end + CONTEXT_SIZE;
        if (maxEnd > contentAsString.length()) {
            maxEnd = contentAsString.length();
        }
        return contentAsString.substring(minStart, maxEnd);
    }

    /**
     * Thrown when the time allowed for matching spam keywords has been exceeded.
     */
    private static final class MatchTimeoutException extends RuntimeException
    {
        private static final long serialVersionUID = 1L;

        MatchTimeoutException()
        {
            super(null, null, false, false);
        }
    }

    /**
     * A {@link CharSequence} wrapper that stops a regex matching operation using it (by throwing a
     * {@link MatchTimeoutException}) when a deadline is exceeded or when the current thread is interrupted.
     */
    private static final class TimeBoundedCharSequence implements CharSequence
    {
        /**
         * Number of character accesses between two checks of the deadline, to keep the check cheap.
         */
        private static final int CHECK_INTERVAL = 4096;

        private final CharSequence sequence;

        private final long deadline;

        private int accessCount;

        TimeBoundedCharSequence(CharSequence sequence, long timeout)
        {
            this.sequence = sequence;
            this.deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeout);
        }

        @Override
        public char charAt(int index)
        {
            if (++this.accessCount >= CHECK_INTERVAL) {
                this.accessCount = 0;
                if (System.nanoTime() - this.deadline > 0 || Thread.currentThread().isInterrupted()) {
                    throw new MatchTimeoutException();
                }
            }
            return this.sequence.charAt(index);
        }

        @Override
        public int length()
        {
            return this.sequence.length();
        }

        @Override
        public CharSequence subSequence(int start, int end)
        {
            return this.sequence.subSequence(start, end);
        }

        @Override
        public String toString()
        {
            return this.sequence.toString();
        }
    }
}
