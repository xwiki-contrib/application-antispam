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

import javax.inject.Inject;
import javax.inject.Singleton;

import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.contrib.antispam.SpamCheckerProtectionManager;
import org.xwiki.contrib.antispam.UserTrustManager;
import org.xwiki.eventstream.Event;
import org.xwiki.eventstream.EventSearchResult;
import org.xwiki.eventstream.EventStore;
import org.xwiki.eventstream.query.SimpleEventQuery;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.EntityReferenceSerializer;

/**
 * Trusts protected users and users who have changed pages other than their own profile, using the events of the
 * event store.
 *
 * @version $Id$
 * @since 1.14.0
 */
@Component
@Singleton
public class DefaultUserTrustManager implements UserTrustManager
{
    @Inject
    private SpamCheckerProtectionManager protectionManager;

    @Inject
    private SpamCheckerModel model;

    @Inject
    private EventStore eventStore;

    @Inject
    private EntityReferenceSerializer<String> entityReferenceSerializer;

    @Override
    public boolean isTrustedUser(DocumentReference userReference, DocumentReference documentReference)
        throws AntiSpamException
    {
        return this.protectionManager.isProtectedUser(userReference, documentReference)
            || hasContributed(userReference, this.model.getTrustedUserMinimumContributions());
    }

    @Override
    public boolean hasContributed(DocumentReference userReference, int minimum) throws AntiSpamException
    {
        if (minimum <= 0) {
            return true;
        }
        String serializedUserReference = this.entityReferenceSerializer.serialize(userReference);
        // Only the total number of hits is needed, not the events themselves.
        SimpleEventQuery query = new SimpleEventQuery(0, 1);
        // Only look for page changes, so that liking a page, for example, isn't counted as a contribution.
        query.eq(Event.FIELD_APPLICATION, "xwiki");
        query.in(Event.FIELD_TYPE, "create", "update", "delete");
        query.eq(Event.FIELD_USER, serializedUserReference);
        // Changes to the user's own profile are not contributions to the wiki: they are where spammers put their links.
        query.not().eq(Event.FIELD_DOCUMENT, serializedUserReference);
        try (EventSearchResult result = this.eventStore.search(query)) {
            return result.getTotalHits() >= minimum;
        } catch (Exception e) {
            throw new AntiSpamException(String.format("Failed to count the changes made by user [%s]",
                userReference), e);
        }
    }
}
