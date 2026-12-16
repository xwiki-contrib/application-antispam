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

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;

import javax.inject.Inject;
import javax.inject.Named;
import javax.inject.Provider;
import javax.inject.Singleton;
import javax.mail.Message;
import javax.mail.Session;
import javax.mail.internet.InternetAddress;
import javax.mail.internet.MimeMessage;

import org.apache.commons.lang3.StringUtils;
import org.slf4j.Logger;
import org.xwiki.component.annotation.Component;
import org.xwiki.component.manager.ComponentManager;
import org.xwiki.contrib.antispam.SpamLogEntry;
import org.xwiki.mail.MailListener;
import org.xwiki.mail.MailSender;
import org.xwiki.mail.MailSenderConfiguration;
import org.xwiki.mail.SessionFactory;
import org.xwiki.model.reference.DocumentReference;

import com.xpn.xwiki.XWikiContext;

/**
 * Default implementation of {@link SpamScanNotifier}, sending a plain text email.
 *
 * @version $Id$
 * @since 1.14.0
 */
@Component
@Singleton
public class DefaultSpamScanNotifier implements SpamScanNotifier
{
    private static final String SPAM_LOG = "xwiki:AntiSpam.Code.SpamLog.WebHome";

    @Inject
    private Logger logger;

    @Inject
    private SpamCheckerModel model;

    /**
     * The mail components are looked up only when there is an email to send, so that the scan works on wikis without
     * them.
     */
    @Inject
    @Named("context")
    private Provider<ComponentManager> componentManagerProvider;

    @Inject
    private Provider<XWikiContext> contextProvider;

    @Override
    public void notify(List<SpamLogEntry> entries)
    {
        List<String> emails = this.model.getScanNotificationEmails();
        if (entries.isEmpty() || emails.isEmpty()) {
            return;
        }
        try {
            ComponentManager componentManager = this.componentManagerProvider.get();
            Session session = componentManager.<SessionFactory>getInstance(SessionFactory.class)
                .create(Collections.emptyMap());
            MimeMessage message = new MimeMessage(session);
            String from =
                componentManager.<MailSenderConfiguration>getInstance(MailSenderConfiguration.class).getFromAddress();
            if (from != null) {
                message.setFrom(new InternetAddress(from));
            }
            message.setRecipients(Message.RecipientType.TO, InternetAddress.parse(String.join(",", emails)));
            message.setSubject(String.format("[AntiSpam] Spam found in %d %s", entries.size(),
                entries.size() == 1 ? "page" : "pages"), StandardCharsets.UTF_8.name());
            message.setText(getText(entries), StandardCharsets.UTF_8.name());
            // Store the status of the email, so that a failure to send it is listed in the mail administration.
            MailListener mailListener = componentManager.getInstance(MailListener.class, "database");
            componentManager.<MailSender>getInstance(MailSender.class)
                .sendAsynchronously(Collections.singletonList(message), session, mailListener);
        } catch (Exception e) {
            this.logger.error("Failed to send the spam found by the scan to [{}].", emails, e);
        }
    }

    private String getText(List<SpamLogEntry> entries)
    {
        StringBuilder text = new StringBuilder("The scan found spam in the following pages:\n\n");
        for (SpamLogEntry entry : entries) {
            // The URL of the page, so that it can be opened from the email.
            String page = entry.getDocumentReference().toString();
            text.append("* ").append(page).append(": ").append(getExternalURL(page)).append('\n');
            text.append("  by ").append(getAuthor(entry.getAuthorReference()))
                .append(entry.isUserDisabled() ? ": the user has been disabled" : ": to review");
            // The author of the entry made the last change of the page, which didn't add the spam.
            if (entry.isAddedEarlier()) {
                text.append(", the spam being already in the page before their change");
            }
            text.append('\n');
        }
        text.append("\nSee the spam log: ").append(getExternalURL(SPAM_LOG)).append('\n');
        return text.toString();
    }

    private String getAuthor(DocumentReference authorReference)
    {
        String author;
        if (authorReference == null) {
            author = "Guest";
        } else {
            String name;
            try {
                XWikiContext xcontext = this.contextProvider.get();
                name = xcontext.getWiki().getPlainUserName(authorReference, xcontext);
            } catch (Exception e) {
                name = null;
            }
            author = StringUtils.isBlank(name) ? authorReference.toString()
                : String.format("%s (%s)", name, authorReference);
        }
        return author;
    }

    private String getExternalURL(String reference)
    {
        try {
            XWikiContext xcontext = this.contextProvider.get();
            return xcontext.getWiki().getExternalURL(reference, "view", xcontext);
        } catch (Exception e) {
            // The URL cannot always be computed outside of a request, e.g. in a scheduler job.
            return reference;
        }
    }
}
