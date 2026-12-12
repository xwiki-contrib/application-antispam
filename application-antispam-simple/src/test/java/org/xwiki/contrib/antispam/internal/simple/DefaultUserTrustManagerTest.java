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

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.contrib.antispam.SpamCheckerProtectionManager;
import org.xwiki.contrib.antispam.UserTrustManager;
import org.xwiki.eventstream.EventQuery;
import org.xwiki.eventstream.EventSearchResult;
import org.xwiki.eventstream.EventStore;
import org.xwiki.eventstream.EventStreamException;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.EntityReferenceSerializer;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link DefaultUserTrustManager}.
 *
 * @version $Id$
 */
@ComponentTest
class DefaultUserTrustManagerTest
{
    private static final DocumentReference USER_REFERENCE = new DocumentReference("xwiki", "XWiki", "User");

    private static final DocumentReference DOCUMENT_REFERENCE = new DocumentReference("xwiki", "Space", "Page");

    @InjectMockComponents
    private DefaultUserTrustManager trustManager;

    @MockComponent
    private SpamCheckerProtectionManager protectionManager;

    @MockComponent
    private SpamCheckerModel model;

    @MockComponent
    private EventStore eventStore;

    @MockComponent
    private EntityReferenceSerializer<String> serializer;

    @BeforeEach
    void setUp()
    {
        when(this.serializer.serialize(USER_REFERENCE)).thenReturn("xwiki:XWiki.User");
        when(this.model.getTrustedUserMinimumContributions()).thenReturn(2);
    }

    private void setContributionCount(long count) throws EventStreamException
    {
        EventSearchResult result = mock(EventSearchResult.class);
        when(result.getTotalHits()).thenReturn(count);
        when(this.eventStore.search(any(EventQuery.class))).thenReturn(result);
    }

    @Test
    void isTrustedUserWhenProtected() throws Exception
    {
        when(this.protectionManager.isProtectedUser(USER_REFERENCE, DOCUMENT_REFERENCE)).thenReturn(true);

        assertTrue(this.trustManager.isTrustedUser(USER_REFERENCE, DOCUMENT_REFERENCE));
        verify(this.eventStore, never()).search(any(EventQuery.class));
    }

    @Test
    void isTrustedUserWhenEnoughContributions() throws Exception
    {
        setContributionCount(2);

        assertTrue(this.trustManager.isTrustedUser(USER_REFERENCE, DOCUMENT_REFERENCE));
    }

    @Test
    void isTrustedUserWhenNotEnoughContributions() throws Exception
    {
        setContributionCount(1);

        assertFalse(this.trustManager.isTrustedUser(USER_REFERENCE, DOCUMENT_REFERENCE));
    }

    @Test
    void isTrustedUserWhenNoContributionRequired() throws Exception
    {
        when(this.model.getTrustedUserMinimumContributions()).thenReturn(0);

        assertTrue(this.trustManager.isTrustedUser(USER_REFERENCE, DOCUMENT_REFERENCE));
        verify(this.eventStore, never()).search(any(EventQuery.class));
    }

    @Test
    void hasContributedWhenEventStoreFails() throws Exception
    {
        when(this.eventStore.search(any(EventQuery.class))).thenThrow(new EventStreamException("error"));

        AntiSpamException exception =
            assertThrows(AntiSpamException.class, () -> this.trustManager.hasContributed(USER_REFERENCE, 1));
        assertEquals("Failed to count the changes made by user [xwiki:XWiki.User]", exception.getMessage());
    }
}
