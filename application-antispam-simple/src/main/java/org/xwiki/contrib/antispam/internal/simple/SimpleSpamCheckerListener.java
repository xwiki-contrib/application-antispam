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

import java.io.StringReader;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import javax.inject.Inject;
import javax.inject.Named;
import javax.inject.Singleton;
import javax.servlet.http.HttpServletRequest;

import org.apache.commons.lang3.StringUtils;
import org.slf4j.Logger;
import org.xwiki.bridge.event.DocumentCreatingEvent;
import org.xwiki.bridge.event.DocumentUpdatingEvent;
import org.xwiki.component.annotation.Component;
import org.xwiki.container.Container;
import org.xwiki.container.Request;
import org.xwiki.container.servlet.ServletRequest;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.contrib.antispam.SpamLog;
import org.xwiki.contrib.antispam.SpamLogEntry;
import org.xwiki.contrib.antispam.SpamCheckerProtectionManager;
import org.xwiki.contrib.antispam.SpamChecker;
import org.xwiki.contrib.antispam.SpamCheckerResult;
import org.xwiki.model.EntityType;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.EntityReference;
import org.xwiki.model.reference.EntityReferenceSerializer;
import org.xwiki.observation.EventListener;
import org.xwiki.observation.event.CancelableEvent;
import org.xwiki.observation.event.Event;

import com.google.common.net.InetAddresses;
import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.doc.XWikiDocument;

@Component
@Named("SimpleSpamChecker")
@Singleton
public class SimpleSpamCheckerListener implements EventListener
{
    private static final String XCONTEXT_MARKER_KEY = "simpleSpamCheckerListener";

    private static final String ANTISPAM_SPACE = "AntiSpam";

    private static final String IP_ADDRESS_CHARACTERS = "0123456789abcdefABCDEF.:";

    private static final String PROFILE_LINK_CONTEXT = "link added to a user profile by an untrusted user";

    @Inject
    private Logger logger;

    @Inject
    @Named("simple")
    private SpamChecker checker;

    @Inject
    private SpamCheckerModel model;

    @Inject
    private Container container;

    @Inject
    private EntityReferenceSerializer<String> entityReferenceSerializer;

    @Inject
    private SpamCheckerProtectionManager protectionManager;

    @Inject
    private ProfileLinkChecker profileLinkChecker;

    @Inject
    private SpamLog spamLog;

    @Override
    public String getName()
    {
        return "SimpleSpamChecker";
    }

    @Override
    public List<Event> getEvents()
    {
        return Arrays.asList(new DocumentUpdatingEvent(), new DocumentCreatingEvent());
    }

    @Override
    public void onEvent(Event event, Object source, Object data)
    {
        if (!(source instanceof XWikiDocument) || !(data instanceof XWikiContext)) {
            return;
        }

        // If we're already handling a document then don't check any other triggered indirectly since it's not required,
        // and it would generate infinite loops...
        XWikiContext xcontext = (XWikiContext) data;
        if (xcontext.containsKey(XCONTEXT_MARKER_KEY)) {
            return;
        }

        // Check that spam checking is active and if not, then return
        if (!this.model.iSpamCheckingActive()) {
            return;
        }

        XWikiDocument document = (XWikiDocument) source;

        // Don't check for spam when editing a page located in the top-level AntiSpam space & in any excluded spaces
        if (isInAntiSpamSpace(document.getDocumentReference())
            || this.model.getExcludedSpaces().contains(this.entityReferenceSerializer.serialize(
            document.getDocumentReference().getParent())))
        {
            return;
        }

        Map<String, Object> parameters = new HashMap<>();

        // Add the IP to the parameters so that content created by known spammer IP can always be considered as spam
        String ip = extractIP();
        if (ip != null) {
            parameters.put("ip", ip);
        }

        // The author is needed to decide whether the IP address of a spammer is enough to consider content as spam, and
        // the document is used in the messages logged.
        DocumentReference currentUserReference = xcontext.getUserReference();
        parameters.put("authorReference", currentUserReference);
        parameters.put("documentReference", document.getDocumentReference());

        try {
            // Note: we serialize the document to XML to have its full content including xobjects, xclass definition,
            // title, name, etc.
            SpamCheckerResult result =
                this.checker.isSpam(new StringReader(document.toXML(true, false, false, false, xcontext)), parameters);
            SpamLogEntry.Reason reason =
                result.getMatchedContent().isEmpty() ? SpamLogEntry.Reason.IP_ADDRESS : SpamLogEntry.Reason.KEYWORDS;
            if (!result.isSpam()) {
                result = checkProfileLinks(document, currentUserReference);
                reason = SpamLogEntry.Reason.PROFILE_LINKS;
            }
            if (result.isSpam()) {
                // Mark that we're handling some spam so that when we save documents in the process they're not
                // processed as spam which could lead to infinite recursions.
                xcontext.put(XCONTEXT_MARKER_KEY, true);

                // Disable the user
                boolean userDisabled = disableUser(currentUserReference, ip, document.getDocumentReference());

                log(new SpamLogEntry(currentUserReference, document.getDocumentReference(), reason,
                    SpamLogEntry.Source.SAVE).setMatchedContent(result.getMatchedContent()).setIP(ip)
                    .setUserDisabled(userDisabled));

                // Cancel the event
                String message = getSpamMessage(result, document.getDocumentReference(), currentUserReference);
                if (event instanceof CancelableEvent) {
                    ((CancelableEvent) event).cancel(message);
                } else {
                    // We're on a version of XWiki that doesn't support cancelling Document saving events. Thus, we
                    // throw an Error (and not an Exception since that one would be caught by the Observation Manager)
                    // to stop the save!
                    throw new Error(message);
                }
            }
        } catch (Exception e) {
            // We failed to check if the content is spam or not, let is go through but log an error
            logger.error("Failed to check for spam in content of [{}]. Please verify if the content contains spam "
                + "manually ", document.getDocumentReference(), e);
        }
    }

    /**
     * Log the spam found, without failing since the save must be cancelled even when the log cannot be written.
     */
    private void log(SpamLogEntry entry)
    {
        try {
            this.spamLog.log(entry);
        } catch (AntiSpamException e) {
            this.logger.error("Failed to log the spam found in [{}]", entry.getDocumentReference(), e);
        }
    }

    /**
     * Consider as spam a user profile in which an untrusted user adds links to domains that are not allowed.
     */
    private SpamCheckerResult checkProfileLinks(XWikiDocument document, DocumentReference authorReference)
        throws AntiSpamException
    {
        List<String> forbiddenLinks = this.profileLinkChecker.getForbiddenLinks(document, authorReference);
        if (forbiddenLinks.isEmpty()) {
            return new SpamCheckerResult(false);
        }
        Map<String, String> matchedContent = new LinkedHashMap<>();
        for (String forbiddenLink : forbiddenLinks) {
            matchedContent.put(forbiddenLink, PROFILE_LINK_CONTEXT);
        }
        return new SpamCheckerResult(true, matchedContent);
    }

    /**
     * @param documentReference the reference to the document being saved
     * @return {@code true} if the document is located directly in the application's top-level {@code AntiSpam} space
     *         (e.g. {@code AntiSpam.Keywords}), {@code false} otherwise (e.g. for {@code Sandbox.AntiSpam.Page})
     */
    private boolean isInAntiSpamSpace(DocumentReference documentReference)
    {
        EntityReference spaceReference = documentReference.getParent();
        return ANTISPAM_SPACE.equals(spaceReference.getName())
            && spaceReference.getParent().getType() == EntityType.WIKI;
    }

    private String getSpamMessage(SpamCheckerResult result, DocumentReference documentReference,
        DocumentReference userReference)
    {
        // If the user is a protected user, display details. Otherwise, just display a generic message so that spammers
        // won't know what triggered the spam detection.
        String message;
        if (this.protectionManager.isProtectedUser(userReference, documentReference)) {
            if (result.getMatchedContent().isEmpty()) {
                message = String.format("The update of [%s] has been cancelled since the IP for user [%s] is in the "
                    + "list of spammer IPs.", documentReference, userReference);
            } else {
                StringBuilder builder = new StringBuilder();
                for (Map.Entry<String, String> entry : result.getMatchedContent().entrySet()) {
                    builder.append('[').append(entry.getKey()).append(" = [...")
                        .append(removeNewLines(entry.getValue())).append("...]]");
                }
                message = String.format("The update of [%s] by user [%s] has been cancelled since it contains spam. "
                    + "Found spam: [%s]", documentReference, userReference, builder);
            }
        } else {
            message = String.format("The update of [%s] has been cancelled since it contains spam.", documentReference);
        }
        return message;
    }

    private String removeNewLines(String input)
    {
        return StringUtils.replace(input, "\n", "<NL>");
    }

    /**
     * Disable the user (so that it cannot log again) but also log it and logs its ip. Don't disable any protected user
     * (known user, known group, admin rights user).
     *
     * @param userReference the reference to the user to disable
     * @param ip the user IP address
     * @param documentReference the reference to the document containing spam
     * @return {@code true} if the user has been disabled, {@code false} if it's a protected user
     * @throws AntiSpamException if there's an error disabling the user
     */
    private boolean disableUser(DocumentReference userReference, String ip, DocumentReference documentReference)
        throws AntiSpamException
    {
        boolean disabled = !this.protectionManager.isProtectedUser(userReference, documentReference);
        if (disabled) {
            // Disable the user
            this.model.disableUser(userReference);

            // Add the user to a list of disabled users because they tried adding some spam
            this.model.logDisabledUser(userReference);

            // Add the IP to the list of spammers
            if (ip != null) {
                this.model.logSpamAddress(ip);
            }
        } else {
            this.logger.warn("User [{}] tried to save document [{}] which contains spam. Since that user is protected,"
                + " it has not been disabled.", userReference, documentReference);
        }
        return disabled;
    }

    private String extractIP()
    {
        String ip = null;
        Request request = this.container.getRequest();
        if (request instanceof ServletRequest) {
            // First check if there's a XFF header
            // See https://en.wikipedia.org/wiki/X-Forwarded-For
            HttpServletRequest servletRequest = ((ServletRequest) request).getHttpServletRequest();
            String xffHeaderValue = servletRequest.getHeader("X-Forwarded-For");
            if (!StringUtils.isBlank(xffHeaderValue)) {
                // The header value is a list, and we need to take the right IP. Deciding which one to take depends on
                // the setup. If XWiki is behind a proxy then the right IP to use is the last but one, otherwise, it's
                // the last one (if XWiki is behind 2 proxies then it's the one before the last but one, etc.).
                // Since this cannot be guessed, we've left it to the user of this extension to configure.
                int position = this.model.getXFFHeaderIPPosition();
                String[] ips = StringUtils.split(xffHeaderValue, ", ");
                String headerIP;
                if (position >= 0 && (ips.length - 1 - position >= 0)) {
                    headerIP = ips[ips.length - 1 - position];
                } else {
                    // No position defined or invalid position, default to the last one, which is the one added by the
                    // closest proxy. The first ones are sent by the client and can contain any value.
                    headerIP = ips[ips.length - 1];
                }
                // Only use values that are IP addresses. Otherwise, don't use any IP since the remote address can be
                // the address of a proxy, shared by all users.
                if (isIPAddress(headerIP)) {
                    ip = headerIP;
                } else {
                    this.logger.debug("Ignoring the X-Forwarded-For header since the value at the configured position "
                        + "is not a valid IP address.");
                }
            } else {
                ip = servletRequest.getRemoteAddr();
            }
        }
        return ip;
    }

    /**
     * Checks that the passed string is a textual IPv4 or IPv6 address literal, without performing any DNS lookup.
     *
     * @param value the value to check
     * @return {@code true} if the value is an IP address, {@code false} otherwise
     */
    private boolean isIPAddress(String value)
    {
        // Only accept hexadecimal digits, dots and colons, since the IPv6 scope id that can follow a '%' character
        // accepts any character.
        return StringUtils.containsOnly(value, IP_ADDRESS_CHARACTERS) && InetAddresses.isInetAddress(value);
    }
}
