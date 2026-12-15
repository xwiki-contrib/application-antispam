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

import java.util.Collection;
import java.util.List;

import org.xwiki.component.annotation.Role;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.model.reference.DocumentReference;

@Role
public interface SpamCheckerModel
{
    List<String> getSpamAddresses();

    List<String> getSpamKeywords();

    /**
     * @param content spam keywords written as in the spam keywords page: one regular expression per line, the empty
     *        lines and the lines starting with {@code #} being ignored
     * @return the spam keywords
     * @since 1.14.0
     */
    List<String> parseKeywords(String content);

    List<String> getKnownUsers();

    List<String> getKnownGroups();

    void logSpamAddress(String ip) throws AntiSpamException;

    void logDisabledUser(DocumentReference authorReference) throws AntiSpamException;

    /**
     * Remove users from the list of the users disabled as spammers, e.g. once they've been deleted.
     *
     * @param userReferences the users to remove from the list
     * @throws AntiSpamException if the list cannot be updated
     */
    void removeDisabledUsers(Collection<DocumentReference> userReferences) throws AntiSpamException;

    void disableUser(DocumentReference authorReference) throws AntiSpamException;

    boolean iSpamCheckingActive();

    /**
     * @return the pages not checked for spam: each line is the reference of a space whose pages are excluded (e.g.
     *         {@code xwiki:Sandbox}), or, when it contains {@code *}, a pattern matching the full references of the
     *         excluded pages, {@code *} matching any characters (e.g. {@code playground*:*} or {@code xwiki:Blog.*})
     */
    List<String> getExcludes();

    int getXFFHeaderIPPosition();

    /**
     * @return the domains to which untrusted users can link from their profile (e.g. {@code github.com}, which also
     *         allows its subdomains, such as {@code www.github.com})
     * @since 1.14.0
     */
    List<String> getAllowedDomains();

    /**
     * @return {@code true} if saving a user profile containing external links (to domains that are not allowed) by an
     *         untrusted user is considered as spam, {@code false} otherwise
     * @since 1.14.0
     */
    boolean isProfileLinkCheckActive();

    /**
     * @return {@code true} if the profiles of untrusted users are sent with a header asking search engines not to
     *         index them nor follow their links, {@code false} otherwise
     * @since 1.14.0
     */
    boolean isUntrustedProfileIndexingPrevented();

    /**
     * @return the number of changes a user must have made to pages other than their own profile to be trusted
     * @since 1.14.0
     */
    int getTrustedUserMinimumContributions();

    /**
     * @return {@code true} if spam keywords only match whole words (e.g. {@code tefl} doesn't match
     *         {@code deleteFlamingo}), {@code false} if they also match inside words
     * @since 1.14.0
     */
    boolean isKeywordWholeWordMatching();

    /**
     * @return the email addresses to which the spam found by the scans is sent, empty to not send any email
     * @since 1.14.0
     */
    List<String> getScanNotificationEmails();

    /**
     * @return the references of the users disabled because they contributed spam, as listed in the disabled users page
     * @since 1.14.0
     */
    List<String> getDisabledUsers();

    /**
     * @return the number of days after which the users disabled as spammers are deleted, 0 to never delete them
     * @since 1.14.0
     */
    int getDisabledUserDeletionDelay();

    /**
     * @return the number of days after which the users who haven't contributed are deleted, 0 (the default) to never
     *         delete them
     * @since 1.14.0
     */
    int getInactiveUserDeletionDelay();
}
