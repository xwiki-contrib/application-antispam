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

import org.xwiki.component.annotation.Role;

import com.xpn.xwiki.doc.XWikiDocument;

/**
 * The history of a page, as needed to tell who added its spam.
 *
 * @version $Id$
 * @since 1.15.0
 */
@Role
public interface DocumentChangeHistory
{
    /**
     * The consecutive versions saved by an author make a single change (e.g. a spammer saving their spam, then
     * fixing a typo): the last change of a page starts after the last version saved by someone else than its last
     * author.
     *
     * @param document a page
     * @return the page before its last change, i.e. its last version saved by someone else than the author of its
     *         last version, {@code null} if its last author saved all its versions, or if its history cannot be
     *         loaded
     */
    XWikiDocument getVersionBeforeLastChange(XWikiDocument document);
}
