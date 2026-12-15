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

import java.net.URL;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.inject.Inject;
import javax.inject.Provider;
import javax.inject.Singleton;

import org.apache.commons.lang3.StringUtils;
import org.apache.commons.lang3.Strings;
import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.contrib.antispam.UserTrustManager;
import org.xwiki.model.EntityType;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.EntityReference;
import org.xwiki.wiki.descriptor.WikiDescriptor;
import org.xwiki.wiki.descriptor.WikiDescriptorManager;
import org.xwiki.wiki.manager.WikiManagerException;

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;
import com.xpn.xwiki.objects.BaseProperty;

/**
 * Considers as forbidden the links to domains that are not listed in {@code AntiSpam.Code.AllowedDomains}, found in user
 * profiles saved by untrusted users.
 *
 * @version $Id$
 * @since 1.14.0
 */
@Component
@Singleton
public class DefaultProfileLinkChecker implements ProfileLinkChecker
{
    private static final EntityReference XWIKI_SPACE_REFERENCE = new EntityReference("XWiki", EntityType.SPACE);

    private static final EntityReference USER_XCLASS_REFERENCE =
        new EntityReference("XWikiUsers", EntityType.DOCUMENT, XWIKI_SPACE_REFERENCE);

    private static final EntityReference COMMENTS_XCLASS_REFERENCE =
        new EntityReference("XWikiComments", EntityType.DOCUMENT, XWIKI_SPACE_REFERENCE);

    /**
     * Matches absolute URLs and captures their host. The URL ends with the first character that cannot be part of it
     * in wiki syntax (e.g. {@code ]} in {@code [[label>>https://example.org]]}) or in XML.
     */
    private static final Pattern URL_PATTERN =
        Pattern.compile("(?i)\\b(?:https?|ftp)://(?:[^\\s/?#@<>\"'\\[\\]|]*@)?([^\\s/?#:<>\"'\\[\\]|)(]+)"
            + "[^\\s<>\"'\\[\\]|]*");

    @Inject
    private SpamCheckerModel model;

    @Inject
    private UserTrustManager userTrustManager;

    @Inject
    private WikiDescriptorManager wikiDescriptorManager;

    @Inject
    private Provider<XWikiContext> contextProvider;

    @Override
    public List<String> getForbiddenLinks(XWikiDocument document, XWikiDocument previousDocument,
        DocumentReference authorReference) throws AntiSpamException
    {
        // Check the cheapest conditions first, since this is called for every document saved.
        if (!this.model.isProfileLinkCheckActive() || document.getXObject(USER_XCLASS_REFERENCE) == null) {
            return Collections.emptyList();
        }
        List<String> forbiddenLinks = getLinksToForbiddenDomains(getUserText(document));
        if (!forbiddenLinks.isEmpty() && previousDocument != null) {
            forbiddenLinks.removeAll(getLinksToForbiddenDomains(getUserText(previousDocument)));
        }
        if (forbiddenLinks.isEmpty()
            || this.userTrustManager.isTrustedUser(authorReference, document.getDocumentReference()))
        {
            return Collections.emptyList();
        }
        return forbiddenLinks;
    }

    /**
     * @param document the user profile
     * @return the text written by users in the profile. Other xobjects are ignored since they can hold URLs that users
     *         don't write, such as the issuer of an OpenID Connect account.
     */
    private String getUserText(XWikiDocument document)
    {
        StringBuilder builder = new StringBuilder();
        builder.append(document.getTitle()).append('\n').append(document.getContent()).append('\n');
        for (EntityReference xclassReference : Arrays.asList(USER_XCLASS_REFERENCE, COMMENTS_XCLASS_REFERENCE)) {
            for (BaseObject xobject : document.getXObjects(xclassReference)) {
                // The list of xobjects can have holes, for the xobjects that have been removed.
                if (xobject != null) {
                    for (Object property : xobject.getFieldList()) {
                        Object value = ((BaseProperty<?>) property).getValue();
                        if (value instanceof String) {
                            builder.append(value).append('\n');
                        }
                    }
                }
            }
        }
        return builder.toString();
    }

    private List<String> getLinksToForbiddenDomains(String content) throws AntiSpamException
    {
        List<String> allowedDomains = null;
        List<String> forbiddenLinks = new ArrayList<>();
        Matcher matcher = URL_PATTERN.matcher(content);
        while (matcher.find()) {
            // Only compute the allowed domains when the content has links, since most saved documents have none.
            if (allowedDomains == null) {
                allowedDomains = getAllowedDomains();
            }
            String host = normalizeHost(matcher.group(1));
            if (!isAllowedHost(host, allowedDomains) && !forbiddenLinks.contains(matcher.group())) {
                forbiddenLinks.add(matcher.group());
            }
        }
        return forbiddenLinks;
    }

    /**
     * @return the domains listed in {@code AntiSpam.Code.AllowedDomains}, and the hosts of the wiki itself: the host of the
     *         current request and the aliases of all the wikis, since links to the wiki's own pages are not spam
     */
    private List<String> getAllowedDomains() throws AntiSpamException
    {
        List<String> allowedDomains = new ArrayList<>();
        for (String allowedDomain : this.model.getAllowedDomains()) {
            allowedDomains.add(normalizeHost(allowedDomain));
        }
        URL requestURL = this.contextProvider.get().getURL();
        if (requestURL != null && StringUtils.isNotEmpty(requestURL.getHost())) {
            allowedDomains.add(normalizeHost(requestURL.getHost()));
        }
        try {
            for (WikiDescriptor wikiDescriptor : this.wikiDescriptorManager.getAll()) {
                for (String alias : wikiDescriptor.getAliases()) {
                    allowedDomains.add(normalizeHost(alias));
                }
            }
        } catch (WikiManagerException e) {
            throw new AntiSpamException("Failed to get the aliases of the wikis", e);
        }
        return allowedDomains;
    }

    private String normalizeHost(String host)
    {
        return Strings.CS.removeEnd(host.trim().toLowerCase(Locale.ROOT), ".");
    }

    private boolean isAllowedHost(String host, List<String> allowedDomains)
    {
        for (String allowedDomain : allowedDomains) {
            // An alias is not a domain: "xwiki" (the alias of the main wiki when no domain is configured) mustn't
            // allow "example.xwiki".
            if (host.equals(allowedDomain) || (allowedDomain.contains(".") && host.endsWith('.' + allowedDomain))) {
                return true;
            }
        }
        return false;
    }
}
