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

import java.util.Collection;
import java.util.List;
import java.util.Set;

import org.xwiki.component.annotation.Role;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.stability.Unstable;

/**
 * Performs cleaning of spam.
 *
 * @version $Id$
 */
@Role
public interface SpamCleaner
{
    /**
     * Get references and last authors of all documents matching a given solr query string.
     *
     * @param solrQueryString the solr query string to search with (e.g. "mcafee")
     * @param nb the number of matching results to return
     * @param offset the start position in the full list of matching results
     * @return the list of references of matching documents and their last authors
     * @exception AntiSpamException if an error occurs, such as a failure to find matching documents
     */
    List<MatchingReference> getMatchingDocuments(String solrQueryString, int nb, int offset) throws AntiSpamException;

    /**
     * Clean the passed documents of all changes made by the passed authors.
     *
     * @param documentReference the reference to the document to clean
     * @param authorReferences the reference to the authors for which to remove all changes from the document
     * @param skipActivityStream if true, then don't generate events in the Activity Stream for the changes made to
     *        the document
     * @exception AntiSpamException if an error occurs
     */
    void cleanDocument(DocumentReference documentReference, Collection<DocumentReference> authorReferences,
        boolean skipActivityStream) throws AntiSpamException;

    /**
     * Find all documents with the passed author.
     *
     * @param authorReference the author for which to return the list of modified documents (i.e., the last author of
     *        the returned documents)
     * @param nb the number of results to return
     * @param offset the start position in the full list of results
     * @return the set of references to documents for which the passed author was the last author
     * @exception AntiSpamException if an error occurs
     */
    Set<DocumentReference> getDocumentsForAuthor(DocumentReference authorReference, int nb, int offset)
        throws AntiSpamException;

    /**
     * Find all user references for the following criteria:
     * <ul>
     *   <li>The user profile page was created more than elapsedDays ago</li>
     *   <li>The user has done at least one document update (create, update, delete) in the wiki</li>
     *   <li>The user profile page doesn't have an avatar (if cleanAuthorsWithAvatars is false)</li>
     *   <li>The user profile page doesn't have an XObject of type XWiki.OIDC.ConsentClass. The reason for this check
     *     is that we can have users who create users on xwiki.org just to be able to log on forum.xwiki.org, for
     *     example (or on l10n.xwiki.org). We don't want to consider these users as inactive and remove their
     *     accounts, or they won't be able to log on these other sites...</li>
     * </ul>
     *
     * @param elapsedDays number of days that the user profile page has seen a modification
     * @param cleanAuthorsWithAvatars if true, then also clean user profiles having an avatar set
     * @param count the maximum number of inactive user references to return
     * @return the inactive author references
     * @throws AntiSpamException if an error occurs
     * @since 1.8
     */
    List<DocumentReference> getInactiveAuthors(int elapsedDays, boolean cleanAuthorsWithAvatars, int count)
        throws AntiSpamException;

    /**
     * Find all the pages changed by an author, other than their own profile, in all the wikis: the pages they created
     * or changed last, the pages of their events and the pages holding one of their revisions, even when someone else
     * changed the page afterwards.
     *
     * @param authorReference the author whose changes to find
     * @param limit the maximum number of pages in each of the two sets returned
     * @return the pages changed by the author, split by how their changes can be removed
     * @throws AntiSpamException if the pages cannot be found
     * @since 1.14.0
     */
    @Unstable
    AuthorChanges getChanges(DocumentReference authorReference, int limit) throws AntiSpamException;

    /**
     * @param elapsedDays the minimum number of days since the users have been disabled
     * @return the users disabled because they contributed spam (and not enabled again since) for more than the passed
     *         number of days, except the protected users: the users deleted by the cleanup
     * @throws AntiSpamException if an error occurs
     * @since 1.14.0
     */
    @Unstable
    List<DocumentReference> getDisabledSpammers(int elapsedDays) throws AntiSpamException;

    /**
     * Count the users disabled because they contributed spam (and not enabled again since) for more than the passed
     * number of days, protected users included: unlike {@link #getDisabledSpammers(int)}, nothing is checked for
     * each user, so the count stays fast however many spammers have been disabled. The implementations that can't
     * count them without checking each user count the ones that {@link #getDisabledSpammers(int)} returns.
     *
     * @param elapsedDays the minimum number of days since the users have been disabled
     * @return the number of users disabled as spammers for more than the passed number of days
     * @throws AntiSpamException if an error occurs
     * @since 1.15.0
     */
    @Unstable
    default long countDisabledSpammers(int elapsedDays) throws AntiSpamException
    {
        return getDisabledSpammers(elapsedDays).size();
    }

    /**
     * Removes all the traces of a spammer from the wiki and its subwikis, as done when cleaning the results of a
     * search for the user on the AntiSpam home page: their changes to the pages that nobody else changed after them
     * (deleting the pages that only hold their changes), their profile with its history, and their events. The pages
     * that someone else changed afterwards are left untouched, to be cleaned by hand (see
     * {@link #getChanges(DocumentReference, int)}). Nothing is
     * moved to the recycle bin and no event is recorded, so that the wiki looks as if the spam had never been there.
     * This cannot be undone.
     *
     * @param authorReference the reference to the spammer
     * @return {@code false} if nothing has been done because the user is protected, {@code true} otherwise
     * @throws AntiSpamException if an error occurs
     * @since 1.14.0
     */
    @Unstable
    boolean purgeAuthor(DocumentReference authorReference) throws AntiSpamException;

    /**
     * @param authorReference the reference to the user to check
     * @return {@code true} if the user has changed pages other than their own profile that still exist, according to
     *         the event stream or to the pages holding their changes, i.e. when purging them could delete content that
     *         isn't spam
     * @throws AntiSpamException if an error occurs
     * @since 1.14.0
     */
    @Unstable
    boolean hasContributedOutsideProfile(DocumentReference authorReference) throws AntiSpamException;

    /**
     * @return all the known users, i.e., users that should not be cleaned and that should be filtered out when listing
     *         filtered changes
     * @throws AntiSpamException if an error occurs
     * @since 1.8
     */
    Set<DocumentReference> getKnownUserReferences() throws AntiSpamException;
}
