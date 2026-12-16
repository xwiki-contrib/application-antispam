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

import java.util.Collections;
import java.util.Set;
import java.util.TreeSet;

import org.xwiki.model.reference.DocumentReference;
import org.xwiki.stability.Unstable;

/**
 * The pages changed by an author (e.g. a spammer), other than their own profile, split by how their changes can be
 * removed.
 *
 * @version $Id$
 * @since 1.14.0
 */
@Unstable
public class AuthorChanges
{
    private final Set<DocumentReference> cleanableDocuments = new TreeSet<>();

    private final Set<DocumentReference> documentsChangedAfterwards = new TreeSet<>();

    private final Set<DocumentReference> deletableDocuments = new TreeSet<>();

    private final boolean limitReached;

    /**
     * Without telling which cleanable pages are deleted: every cleanable page is reported as revertable, and the limit
     * as not reached. Use {@link #AuthorChanges(Set, Set, Set, boolean)} to tell them.
     *
     * @param cleanableDocuments the pages that nobody else changed after the author, whose changes can be removed
     *        by deleting their revisions (and the page itself when it only holds their changes)
     * @param documentsChangedAfterwards the pages that someone else changed after the author: removing the revisions
     *        of the author wouldn't remove their changes from the later revisions, so they have to be cleaned by hand
     */
    public AuthorChanges(Set<DocumentReference> cleanableDocuments, Set<DocumentReference> documentsChangedAfterwards)
    {
        this(cleanableDocuments, Collections.emptySet(), documentsChangedAfterwards, false);
    }

    /**
     * @param cleanableDocuments the pages that nobody else changed after the author, whose changes can be removed
     *        by deleting their revisions (and the page itself when it only holds their changes)
     * @param deletableDocuments among the cleanable pages, the ones holding only changes of the author, which removing
     *        their changes deletes; the others are reverted to the version before the author's changes
     * @param documentsChangedAfterwards the pages that someone else changed after the author: removing the revisions
     *        of the author wouldn't remove their changes from the later revisions, so they have to be cleaned by hand
     * @param limitReached {@code true} if the author changed more pages than were looked for, so that some of their
     *        changes aren't listed
     * @since 1.16.0
     */
    public AuthorChanges(Set<DocumentReference> cleanableDocuments, Set<DocumentReference> deletableDocuments,
        Set<DocumentReference> documentsChangedAfterwards, boolean limitReached)
    {
        this.cleanableDocuments.addAll(cleanableDocuments);
        this.documentsChangedAfterwards.addAll(documentsChangedAfterwards);
        // Only the cleanable pages can be deleted.
        deletableDocuments.stream().filter(this.cleanableDocuments::contains).forEach(this.deletableDocuments::add);
        this.limitReached = limitReached;
    }

    /**
     * @return the pages that nobody else changed after the author, whose changes can be removed automatically
     */
    public Set<DocumentReference> getCleanableDocuments()
    {
        return Collections.unmodifiableSet(this.cleanableDocuments);
    }

    /**
     * @return among the cleanable pages, the ones holding only changes of the author, which removing their changes
     *         deletes
     * @since 1.16.0
     */
    public Set<DocumentReference> getDeletableDocuments()
    {
        return Collections.unmodifiableSet(this.deletableDocuments);
    }

    /**
     * @return among the cleanable pages, the ones holding changes of other users too, which removing the changes of
     *         the author reverts to the version before them
     * @since 1.16.0
     */
    public Set<DocumentReference> getRevertableDocuments()
    {
        Set<DocumentReference> revertableDocuments = new TreeSet<>(this.cleanableDocuments);
        revertableDocuments.removeAll(this.deletableDocuments);
        return Collections.unmodifiableSet(revertableDocuments);
    }

    /**
     * @return {@code true} if the author changed more pages than were looked for, so that some of their changes aren't
     *         listed
     * @since 1.16.0
     */
    public boolean isLimitReached()
    {
        return this.limitReached;
    }

    /**
     * @return the pages to clean by hand: the pages that someone else changed after the author, and the pages whose
     *         translations the author changed
     */
    public Set<DocumentReference> getDocumentsChangedAfterwards()
    {
        return Collections.unmodifiableSet(this.documentsChangedAfterwards);
    }

    /**
     * @return {@code true} if the author hasn't changed any page other than their profile
     */
    public boolean isEmpty()
    {
        return this.cleanableDocuments.isEmpty() && this.documentsChangedAfterwards.isEmpty();
    }
}
