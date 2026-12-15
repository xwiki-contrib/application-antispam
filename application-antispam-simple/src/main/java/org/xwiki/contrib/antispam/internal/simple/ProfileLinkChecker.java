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

import org.xwiki.component.annotation.Role;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.contrib.antispam.UserTrustManager;
import org.xwiki.model.reference.DocumentReference;

import com.xpn.xwiki.doc.XWikiDocument;

/**
 * Finds the external links that an author isn't allowed to put in a user profile. Spammers register accounts only to
 * add links to the sites they promote in their profile, and since each of them promotes a different site, spam
 * keywords cannot catch them.
 *
 * @version $Id$
 * @since 1.14.0
 */
@Role
public interface ProfileLinkChecker
{
    /**
     * @param document the document being saved or scanned, in which links are looked for in the text that users write
     *        in their profile: the content, the title, the user xobject and the comments
     * @param previousDocument the document before the save, whose links are not the author's doing (e.g. a link that
     *        an admin added, kept when the user saves their profile), or {@code null} to check all the links of the
     *        document (e.g. when scanning it, or when it's new)
     * @param authorReference the reference to the user saving the document, {@code null} for the guest user
     * @return the external links (URLs) that are forbidden: links to domains that are neither allowed nor the wiki's
     *         own, not present in the previous document, when the document is a user profile, the author is not
     *         trusted (see {@link UserTrustManager}) and the check is active; an empty list otherwise
     * @throws AntiSpamException if it cannot be decided whether the author is trusted
     */
    List<String> getForbiddenLinks(XWikiDocument document, XWikiDocument previousDocument,
        DocumentReference authorReference) throws AntiSpamException;
}
