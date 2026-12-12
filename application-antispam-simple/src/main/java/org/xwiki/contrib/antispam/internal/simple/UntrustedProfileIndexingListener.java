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
import java.util.List;

import javax.inject.Inject;
import javax.inject.Named;
import javax.inject.Singleton;

import org.slf4j.Logger;
import org.xwiki.bridge.event.ActionExecutingEvent;
import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.contrib.antispam.UserTrustManager;
import org.xwiki.model.EntityType;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.EntityReference;
import org.xwiki.observation.EventListener;
import org.xwiki.observation.event.Event;

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.web.XWikiResponse;

/**
 * Asks search engines not to index the profiles of untrusted users nor follow their links, so that spammers gain
 * nothing from putting links in their profile. Uses the {@code X-Robots-Tag} HTTP header since there's no way to add
 * a {@code meta} tag to the HTML head of a page without modifying the skin.
 *
 * @version $Id$
 * @since 1.14
 */
@Component
@Named(UntrustedProfileIndexingListener.NAME)
@Singleton
public class UntrustedProfileIndexingListener implements EventListener
{
    /**
     * The name of this listener.
     */
    public static final String NAME = "AntiSpamUntrustedProfileIndexing";

    static final String ROBOTS_HEADER = "X-Robots-Tag";

    static final String ROBOTS_HEADER_VALUE = "noindex, nofollow";

    private static final EntityReference USER_XCLASS_REFERENCE = new EntityReference("XWikiUsers",
        EntityType.DOCUMENT, new EntityReference("XWiki", EntityType.SPACE));

    @Inject
    private Logger logger;

    @Inject
    private SpamCheckerModel model;

    @Inject
    private UserTrustManager userTrustManager;

    @Override
    public String getName()
    {
        return NAME;
    }

    @Override
    public List<Event> getEvents()
    {
        return Collections.singletonList(new ActionExecutingEvent("view"));
    }

    @Override
    public void onEvent(Event event, Object source, Object data)
    {
        if (!(source instanceof XWikiDocument) || !(data instanceof XWikiContext)) {
            return;
        }
        XWikiDocument document = (XWikiDocument) source;
        XWikiContext xcontext = (XWikiContext) data;
        XWikiResponse response = xcontext.getResponse();
        if (response == null || document.getXObject(USER_XCLASS_REFERENCE) == null
            || !this.model.isUntrustedProfileIndexingPrevented())
        {
            return;
        }
        // The profile page of a user has the same reference as the user.
        DocumentReference userReference = document.getDocumentReference();
        try {
            if (!this.userTrustManager.isTrustedUser(userReference, null)) {
                response.setHeader(ROBOTS_HEADER, ROBOTS_HEADER_VALUE);
            }
        } catch (AntiSpamException e) {
            this.logger.warn("Failed to check whether user [{}] is trusted. Search engines are allowed to index their "
                + "profile. Root cause: [{}]", userReference, e.getMessage());
        }
    }
}
