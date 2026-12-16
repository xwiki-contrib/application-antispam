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

import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Properties;

import javax.inject.Named;
import javax.inject.Provider;
import javax.mail.Message;
import javax.mail.Session;
import javax.mail.internet.MimeMessage;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.mockito.ArgumentCaptor;
import org.xwiki.component.manager.ComponentManager;
import org.xwiki.contrib.antispam.SpamLogEntry;
import org.xwiki.mail.MailListener;
import org.xwiki.mail.MailSender;
import org.xwiki.mail.MailSenderConfiguration;
import org.xwiki.mail.SessionFactory;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.test.LogLevel;
import org.xwiki.test.junit5.LogCaptureExtension;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectComponentManager;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;
import org.xwiki.test.mockito.MockitoComponentManager;

import com.xpn.xwiki.XWiki;
import com.xpn.xwiki.XWikiContext;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link DefaultSpamScanNotifier}.
 *
 * @version $Id$
 */
@ComponentTest
class DefaultSpamScanNotifierTest
{
    private static final DocumentReference AUTHOR_REFERENCE = new DocumentReference("xwiki", "XWiki", "Spammer");

    @RegisterExtension
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.WARN);

    @InjectMockComponents
    private DefaultSpamScanNotifier notifier;

    @MockComponent
    private SpamCheckerModel model;

    @MockComponent
    private MailSender mailSender;

    @MockComponent
    private SessionFactory sessionFactory;

    @MockComponent
    private MailSenderConfiguration mailConfiguration;

    @MockComponent
    @Named("database")
    private MailListener mailListener;

    @InjectComponentManager
    private MockitoComponentManager componentManager;

    @MockComponent
    @Named("context")
    private Provider<ComponentManager> componentManagerProvider;

    @MockComponent
    private Provider<XWikiContext> contextProvider;

    private Session session;

    private List<SpamLogEntry> entries;

    @BeforeEach
    void setUp() throws Exception
    {
        this.session = Session.getInstance(new Properties());
        when(this.sessionFactory.create(any())).thenReturn(this.session);
        when(this.componentManagerProvider.get()).thenReturn(this.componentManager);
        when(this.mailConfiguration.getFromAddress()).thenReturn("wiki@example.org");
        XWikiContext xcontext = mock(XWikiContext.class);
        XWiki xwiki = mock(XWiki.class);
        when(this.contextProvider.get()).thenReturn(xcontext);
        when(xcontext.getWiki()).thenReturn(xwiki);
        when(xwiki.getExternalURL("xwiki:AntiSpam.Code.SpamLog.WebHome", "view", xcontext))
            .thenReturn("https://wiki.example.org/xwiki/bin/view/AntiSpam/Code/SpamLog/");
        when(xwiki.getExternalURL("xwiki:XWiki.Spammer", "view", xcontext))
            .thenReturn("https://wiki.example.org/xwiki/bin/view/XWiki/Spammer");
        when(xwiki.getExternalURL("xwiki:Sandbox.Page", "view", xcontext))
            .thenReturn("https://wiki.example.org/xwiki/bin/view/Sandbox/Page");
        when(xwiki.getPlainUserName(AUTHOR_REFERENCE, xcontext)).thenReturn("Spam Bot");

        SpamLogEntry disabledEntry = new SpamLogEntry(AUTHOR_REFERENCE, new DocumentReference("xwiki", "XWiki",
            "Spammer"), SpamLogEntry.Reason.PROFILE_LINKS, SpamLogEntry.Source.SCAN).setUserDisabled(true);
        // The guest only made the last change of the page, which didn't add its spam.
        SpamLogEntry guestEntry = new SpamLogEntry(null, new DocumentReference("xwiki", "Sandbox", "Page"),
            SpamLogEntry.Reason.KEYWORDS, SpamLogEntry.Source.SCAN).setAddedEarlier(true);
        this.entries = List.of(disabledEntry, guestEntry);
    }

    @Test
    void notifySendsTheSpamFound() throws Exception
    {
        when(this.model.getScanNotificationEmails()).thenReturn(List.of("admin@example.org", "spam@example.org"));

        this.notifier.notify(this.entries);

        MimeMessage message = getSentMessage();
        assertEquals("wiki@example.org", message.getFrom()[0].toString());
        assertEquals("admin@example.org", message.getRecipients(Message.RecipientType.TO)[0].toString());
        assertEquals("spam@example.org", message.getRecipients(Message.RecipientType.TO)[1].toString());
        assertEquals("[AntiSpam] Spam found in 2 pages", message.getSubject());
        assertEquals("""
            The scan found spam in the following pages:

            * xwiki:XWiki.Spammer: https://wiki.example.org/xwiki/bin/view/XWiki/Spammer
              by Spam Bot (xwiki:XWiki.Spammer): the user has been disabled
            * xwiki:Sandbox.Page: https://wiki.example.org/xwiki/bin/view/Sandbox/Page
              by Guest: to review, the spam being already in the page before their change

            See the spam log: https://wiki.example.org/xwiki/bin/view/AntiSpam/Code/SpamLog/
            """, message.getContent());
    }

    @Test
    void notifyASinglePage() throws Exception
    {
        when(this.model.getScanNotificationEmails()).thenReturn(List.of("admin@example.org"));

        this.notifier.notify(this.entries.subList(1, 2));

        assertEquals("[AntiSpam] Spam found in 1 page", getSentMessage().getSubject());
    }

    @Test
    void notifyWhenMailIsNotAvailable()
    {
        when(this.model.getScanNotificationEmails()).thenReturn(List.of("admin@example.org"));
        this.componentManager.unregisterComponent(MailSender.class, "default");

        this.notifier.notify(this.entries);

        assertEquals("Failed to send the spam found by the scan to [[admin@example.org]].",
            this.logCapture.getMessage(0));
    }

    @Test
    void notifyWithoutEmails()
    {
        when(this.model.getScanNotificationEmails()).thenReturn(Collections.emptyList());

        this.notifier.notify(this.entries);

        verifyNoInteractions(this.mailSender);
    }

    @Test
    void notifyWithoutSpam()
    {
        when(this.model.getScanNotificationEmails()).thenReturn(List.of("admin@example.org"));

        this.notifier.notify(Collections.emptyList());

        verifyNoInteractions(this.mailSender);
    }

    @Test
    void notifyWhenTheEmailCannotBeSent()
    {
        when(this.model.getScanNotificationEmails()).thenReturn(List.of("admin@example.org"));
        doThrow(new RuntimeException("error")).when(this.mailSender).sendAsynchronously(any(), any(), any());

        this.notifier.notify(this.entries);

        assertEquals("Failed to send the spam found by the scan to [[admin@example.org]].",
            this.logCapture.getMessage(0));
    }

    @SuppressWarnings("unchecked")
    private MimeMessage getSentMessage()
    {
        ArgumentCaptor<Iterable<MimeMessage>> messagesCaptor = ArgumentCaptor.forClass(Iterable.class);
        verify(this.mailSender).sendAsynchronously(messagesCaptor.capture(), same(this.session),
            same(this.mailListener));
        Iterator<MimeMessage> messages = messagesCaptor.getValue().iterator();
        MimeMessage message = messages.next();
        assertFalse(messages.hasNext());
        return message;
    }
}
