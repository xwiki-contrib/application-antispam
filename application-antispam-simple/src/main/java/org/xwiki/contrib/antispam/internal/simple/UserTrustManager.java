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
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.model.reference.DocumentReference;

/**
 * Decides whether a user can be trusted, i.e. is protected (see
 * {@link org.xwiki.contrib.antispam.SpamCheckerProtectionManager}) or has already contributed to the wiki. Spammers
 * usually register only to put links in their profile, without contributing anything else.
 *
 * @version $Id$
 * @since 1.14
 */
@Role
public interface UserTrustManager
{
    /**
     * @param userReference the reference to the user to check, {@code null} for the guest user (which is trusted
     *        since it cannot be disabled, in the same way as for protected users)
     * @param documentReference the reference to the document being saved or viewed, used to check whether the user
     *        has Admin rights on it, can be {@code null}
     * @return {@code true} if the user is protected or has made at least the configured number of changes to pages
     *         other than their own profile, {@code false} otherwise
     * @throws AntiSpamException if the changes made by the user cannot be counted
     */
    boolean isTrustedUser(DocumentReference userReference, DocumentReference documentReference)
        throws AntiSpamException;

    /**
     * @param userReference the reference to the user to check
     * @param minimum the number of changes to look for
     * @return {@code true} if the user has made at least {@code minimum} changes (creating, updating or deleting a
     *         page) to pages other than their own profile, {@code false} otherwise
     * @throws AntiSpamException if the changes made by the user cannot be counted
     */
    boolean hasContributed(DocumentReference userReference, int minimum) throws AntiSpamException;
}
