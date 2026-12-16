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
package org.xwiki.contrib.antispam;

import org.junit.jupiter.api.Test;
import org.xwiki.model.reference.DocumentReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for {@link SpamLogEntry}.
 *
 * @version $Id$
 */
class SpamLogEntryTest
{
    private static final DocumentReference DOCUMENT_REFERENCE = new DocumentReference("xwiki", "Space", "Page");

    @Test
    void getStatusWhenNotSet()
    {
        // Spam left in a page by an author who couldn't be disabled has to be reviewed.
        SpamLogEntry scanEntry = newEntry(SpamLogEntry.Source.SCAN);
        assertEquals(SpamLogEntry.Status.TO_REVIEW, scanEntry.getStatus());
        assertTrue(scanEntry.isToReview());

        assertEquals(SpamLogEntry.Status.HANDLED, scanEntry.setUserDisabled(true).getStatus());
        assertFalse(scanEntry.isToReview());
        assertEquals(SpamLogEntry.Status.HANDLED, newEntry(SpamLogEntry.Source.SAVE).getStatus());

        // Spam added by an earlier change than the one of the author, who isn't disabled, has to be reviewed too.
        SpamLogEntry addedEarlierEntry = newEntry(SpamLogEntry.Source.SCAN).setAddedEarlier(true);
        assertTrue(addedEarlierEntry.isAddedEarlier());
        assertTrue(addedEarlierEntry.isToReview());
        assertFalse(newEntry(SpamLogEntry.Source.SCAN).isAddedEarlier());
    }

    @Test
    void getStatusWhenSet()
    {
        SpamLogEntry entry = newEntry(SpamLogEntry.Source.SCAN).setStatus(SpamLogEntry.Status.NOT_SPAM);
        assertEquals(SpamLogEntry.Status.NOT_SPAM, entry.getStatus());
        assertFalse(entry.isToReview());

        assertEquals(SpamLogEntry.Status.TO_REVIEW, entry.setStatus(null).getStatus());
    }

    private SpamLogEntry newEntry(SpamLogEntry.Source source)
    {
        return new SpamLogEntry(null, DOCUMENT_REFERENCE, SpamLogEntry.Reason.KEYWORDS, source);
    }
}
