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
package org.xwiki.contrib.antispam.internal;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.mockito.ArgumentCaptor;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.contrib.antispam.SpamCleaner;
import org.xwiki.contrib.antispam.SpamLog;
import org.xwiki.contrib.antispam.SpamLogEntry;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.test.LogLevel;
import org.xwiki.test.junit5.LogCaptureExtension;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link PurgeAuthorsJob}.
 *
 * @version $Id$
 */
@ComponentTest
class PurgeAuthorsJobTest
{
    private static final DocumentReference SPAMMER1 = new DocumentReference("xwiki", "XWiki", "Spammer1");

    private static final DocumentReference SPAMMER2 = new DocumentReference("xwiki", "XWiki", "Spammer2");

    private static final DocumentReference ADMIN = new DocumentReference("xwiki", "XWiki", "Admin");

    @RegisterExtension
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.INFO);

    @InjectMockComponents
    private PurgeAuthorsJob job;

    @MockComponent
    private SpamCleaner cleaner;

    @MockComponent
    private SpamLog spamLog;

    @Test
    void purgeEachAuthor() throws Exception
    {
        when(this.cleaner.purgeAuthor(SPAMMER1)).thenReturn(true);
        when(this.cleaner.purgeAuthor(SPAMMER2)).thenReturn(true);

        run(SPAMMER1, SPAMMER2);

        verify(this.cleaner).purgeAuthor(SPAMMER1);
        verify(this.cleaner).purgeAuthor(SPAMMER2);
        assertLogs("User [xwiki:XWiki.Spammer1] has been deleted, with their changes and their events.",
            "User [xwiki:XWiki.Spammer2] has been deleted, with their changes and their events.");
    }

    @Test
    void purgeTheOtherAuthorsWhenOneFails() throws Exception
    {
        when(this.cleaner.purgeAuthor(SPAMMER1)).thenThrow(new AntiSpamException("error"));
        when(this.cleaner.purgeAuthor(ADMIN)).thenReturn(false);
        when(this.cleaner.purgeAuthor(SPAMMER2)).thenReturn(true);

        run(SPAMMER1, ADMIN, SPAMMER2);

        verify(this.cleaner).purgeAuthor(SPAMMER2);
        assertLogs("Failed to delete user [xwiki:XWiki.Spammer1].",
            "User [xwiki:XWiki.Admin] hasn't been deleted since it's a protected user.",
            "User [xwiki:XWiki.Spammer2] has been deleted, with their changes and their events.");
    }

    @Test
    void purgeAndLogTheAuthors() throws Exception
    {
        when(this.cleaner.purgeAuthor(SPAMMER1)).thenReturn(true);
        when(this.cleaner.purgeAuthor(SPAMMER2)).thenReturn(true);
        PurgeAuthorsRequest request = new PurgeAuthorsRequest();
        request.setAuthorReferences(List.of(SPAMMER1, SPAMMER2));
        // The first spammer has been found with keywords, the second by looking at their changes.
        request.setLoggedMatches(Map.of(SPAMMER1, Map.of("casino", "best casino")));
        request.setReviewerReference(ADMIN);

        this.job.initialize(request);
        this.job.run();

        ArgumentCaptor<SpamLogEntry> entryCaptor = ArgumentCaptor.forClass(SpamLogEntry.class);
        verify(this.spamLog, times(2)).log(entryCaptor.capture());
        SpamLogEntry entry = entryCaptor.getAllValues().get(0);
        assertEquals(SPAMMER1, entry.getAuthorReference());
        assertEquals(SpamLogEntry.Reason.KEYWORDS, entry.getReason());
        assertEquals(SpamLogEntry.Source.MANUAL, entry.getSource());
        assertEquals(SpamLogEntry.Status.SPAM, entry.getStatus());
        assertEquals(ADMIN, entry.getReviewerReference());
        assertEquals(Map.of("casino", "best casino"), entry.getMatchedContent());
        entry = entryCaptor.getAllValues().get(1);
        assertEquals(SPAMMER2, entry.getAuthorReference());
        assertEquals(SpamLogEntry.Reason.ADMINISTRATOR, entry.getReason());
        assertEquals(Map.of(), entry.getMatchedContent());
        assertLogs("User [xwiki:XWiki.Spammer1] has been deleted, with their changes and their events.",
            "User [xwiki:XWiki.Spammer2] has been deleted, with their changes and their events.");
    }

    @Test
    void purgeWithoutLoggingWhenNoMatchesAreGiven() throws Exception
    {
        when(this.cleaner.purgeAuthor(SPAMMER1)).thenReturn(true);

        run(SPAMMER1);

        verifyNoInteractions(this.spamLog);
        assertLogs("User [xwiki:XWiki.Spammer1] has been deleted, with their changes and their events.");
    }

    private void run(DocumentReference... authorReferences)
    {
        PurgeAuthorsRequest request = new PurgeAuthorsRequest();
        request.setAuthorReferences(List.of(authorReferences));
        this.job.initialize(request);
        this.job.run();
    }

    /**
     * Assert the messages logged by the purge, between the ones of the job framework.
     */
    private void assertLogs(String... messages)
    {
        List<String> expected = new ArrayList<>();
        expected.add("Starting job of type [antispamPurge] with identifier [[antispamPurge]]");
        expected.addAll(Arrays.asList(messages));
        expected.add("Finished job of type [antispamPurge] with identifier [[antispamPurge]]");
        List<String> actual = new ArrayList<>();
        for (int i = 0; i < this.logCapture.size(); i++) {
            actual.add(this.logCapture.getMessage(i));
        }
        assertEquals(expected, actual);
    }
}
