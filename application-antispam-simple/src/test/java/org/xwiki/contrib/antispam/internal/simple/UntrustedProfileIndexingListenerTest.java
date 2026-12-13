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
import org.junit.jupiter.api.extension.RegisterExtension;
import org.xwiki.bridge.event.ActionExecutingEvent;
import org.xwiki.container.Container;
import org.xwiki.container.Response;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.contrib.antispam.UserTrustManager;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.EntityReference;
import org.xwiki.test.LogLevel;
import org.xwiki.test.junit5.LogCaptureExtension;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link UntrustedProfileIndexingListener}.
 *
 * @version $Id$
 */
@ComponentTest
class UntrustedProfileIndexingListenerTest
{
    private static final DocumentReference USER_REFERENCE = new DocumentReference("xwiki", "XWiki", "User");

    @RegisterExtension
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.WARN);

    @InjectMockComponents
    private UntrustedProfileIndexingListener listener;

    @MockComponent
    private SpamCheckerModel model;

    @MockComponent
    private UserTrustManager userTrustManager;

    @MockComponent
    private Container container;

    private XWikiContext xcontext;

    private Response response;

    private XWikiDocument profile;

    @BeforeEach
    void setUp()
    {
        this.response = mock(Response.class);
        when(this.container.getResponse()).thenReturn(this.response);
        this.xcontext = mock(XWikiContext.class);
        this.profile = mock(XWikiDocument.class);
        when(this.profile.getDocumentReference()).thenReturn(USER_REFERENCE);
        when(this.profile.getXObject(any(EntityReference.class))).thenReturn(new BaseObject());
        when(this.model.isUntrustedProfileIndexingPrevented()).thenReturn(true);
    }

    private void view(XWikiDocument document)
    {
        this.listener.onEvent(new ActionExecutingEvent("view"), document, this.xcontext);
    }

    @Test
    void onEventWhenUntrustedProfile()
    {
        view(this.profile);

        verify(this.response).setHeader("X-Robots-Tag", "noindex, nofollow");
    }

    @Test
    void onEventWhenTrustedProfile() throws Exception
    {
        when(this.userTrustManager.isTrustedUser(USER_REFERENCE, null)).thenReturn(true);

        view(this.profile);

        verify(this.response, never()).setHeader(any(), any());
    }

    @Test
    void onEventWhenNotAProfile() throws Exception
    {
        view(mock(XWikiDocument.class));

        verify(this.response, never()).setHeader(any(), any());
        verify(this.userTrustManager, never()).isTrustedUser(any(), any());
    }

    @Test
    void onEventWhenPreventionIsNotActive()
    {
        when(this.model.isUntrustedProfileIndexingPrevented()).thenReturn(false);

        view(this.profile);

        verify(this.response, never()).setHeader(any(), any());
    }

    @Test
    void onEventWhenTrustCannotBeChecked() throws Exception
    {
        when(this.userTrustManager.isTrustedUser(USER_REFERENCE, null)).thenThrow(new AntiSpamException("error"));

        view(this.profile);

        verify(this.response, never()).setHeader(any(), any());
        assertEquals("Failed to check whether user [xwiki:XWiki.User] is trusted. Search engines are allowed to "
            + "index their profile. Root cause: [error]", this.logCapture.getMessage(0));
    }
}
