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

import java.util.Date;
import java.util.List;

import org.xwiki.component.annotation.Role;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.stability.Unstable;

/**
 * The log of the spam found, when pages are saved or scanned.
 *
 * @version $Id$
 * @since 1.14.0
 */
@Role
@Unstable
public interface SpamLog
{
    /**
     * Add an entry to the log.
     *
     * @param entry the entry to add
     * @throws AntiSpamException if the entry cannot be saved
     */
    void log(SpamLogEntry entry) throws AntiSpamException;

    /**
     * @param offset the number of entries to skip
     * @param limit the maximum number of entries to return
     * @param toReviewOnly {@code true} to only return the entries still to review (see
     *            {@link SpamLogEntry.Status#TO_REVIEW})
     * @return the entries, most recent first
     * @throws AntiSpamException if the entries cannot be read
     */
    List<SpamLogEntry> getEntries(int offset, int limit, boolean toReviewOnly) throws AntiSpamException;

    /**
     * @param since the date from which to count the entries, {@code null} to count all of them
     * @param source the source of the entries to count, {@code null} for any source
     * @param status the status of the entries to count, {@code null} for any status
     * @return the number of matching entries
     * @throws AntiSpamException if the entries cannot be counted
     */
    long countEntries(Date since, SpamLogEntry.Source source, SpamLogEntry.Status status) throws AntiSpamException;

    /**
     * @param documentReference the reference to a page
     * @param since the date from which to look for entries
     * @return {@code true} if spam found in the passed page has been logged since the passed date
     * @throws AntiSpamException if the log cannot be read
     */
    boolean hasEntry(DocumentReference documentReference, Date since) throws AntiSpamException;
}
