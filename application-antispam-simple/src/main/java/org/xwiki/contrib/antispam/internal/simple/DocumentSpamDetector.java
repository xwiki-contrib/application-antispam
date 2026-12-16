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
import java.util.Map;

import org.xwiki.component.annotation.Role;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.contrib.antispam.SpamLogEntry;
import org.xwiki.model.reference.DocumentReference;

import com.xpn.xwiki.doc.XWikiDocument;

/**
 * Runs all the spam checks on a page: the spam keywords and the spammer IP addresses, then the links added to user
 * profiles by untrusted users. Used both when pages are saved and when they're scanned.
 *
 * @version $Id$
 * @since 1.14.0
 */
@Role
public interface DocumentSpamDetector
{
    /**
     * @param documentReference the reference to a page
     * @return {@code false} if the page is never checked for spam (pages of the top-level {@code AntiSpam} space and
     *         of the excluded spaces), {@code true} otherwise
     */
    boolean isChecked(DocumentReference documentReference);

    /**
     * @param document the page to check
     * @param authorReference the reference to the author of the content to check, {@code null} for the guest user
     * @param ip the IP address of the author, {@code null} if unknown (in which case the spammer IP addresses are
     *        not checked)
     * @param source when the check is done
     * @return the spam found (without deciding whether the author is disabled), or {@code null} if none; for a scan,
     *         which checks the whole page, the entry says whether the last change of the page added the spam (see
     *         {@link SpamLogEntry#isAddedEarlier()})
     * @throws AntiSpamException if the page cannot be checked
     */
    SpamLogEntry detect(XWikiDocument document, DocumentReference authorReference, String ip,
        SpamLogEntry.Source source) throws AntiSpamException;

    /**
     * Look for the passed spam keywords in a page, as when checking it for spam.
     *
     * @param document the page to check
     * @param keywords the spam keywords to look for, instead of the configured ones
     * @return the text matching the keywords, with the content around it, empty if none
     * @throws AntiSpamException if the page cannot be checked
     */
    Map<String, String> matchKeywords(XWikiDocument document, List<String> keywords) throws AntiSpamException;
}
