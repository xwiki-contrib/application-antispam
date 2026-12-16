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

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.inject.Provider;
import jakarta.inject.Singleton;

import org.apache.commons.lang3.StringUtils;
import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.antispam.SpamCleaner;
import org.xwiki.contrib.antispam.UserTrustManager;
import org.xwiki.eventstream.Event;
import org.xwiki.eventstream.EventSearchResult;
import org.xwiki.eventstream.EventStore;
import org.xwiki.eventstream.query.SimpleEventQuery;
import org.xwiki.eventstream.query.SortableEventQuery.SortClause.Order;
import org.xwiki.livedata.LiveData;
import org.xwiki.livedata.LiveDataEntryStore;
import org.xwiki.livedata.LiveDataException;
import org.xwiki.livedata.LiveDataQuery;
import org.xwiki.model.EntityType;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.EntityReference;
import org.xwiki.model.reference.EntityReferenceSerializer;
import org.xwiki.security.authorization.ContextualAuthorizationManager;
import org.xwiki.security.authorization.Right;
import org.xwiki.xml.XMLUtils;

import com.xpn.xwiki.XWiki;
import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.XWikiException;
import com.xpn.xwiki.objects.BaseObject;

/**
 * The recent changes of the wikis (the events of the pages), displayed on the AntiSpam home page for reviewing them.
 *
 * @version $Id$
 * @since 1.14.0
 */
@Component
@Named(EventsLiveDataSource.ID)
@Singleton
public class EventsLiveDataEntryStore implements LiveDataEntryStore
{
    static final String DATE = "date";

    static final String PAGE = "page";

    static final String AUTHOR = "author";

    static final String TYPE = "type";

    static final String WIKI = "wiki";

    static final String ID = "id";

    static final String SELECT = "select";

    static final String ACTIONS = "actions";

    /**
     * The URL marking a change and the older ones as reviewed, followed by the action of the actions property. The
     * source parameter of the same name gives the URL of the page recording the review, to which the date of the
     * change is added.
     */
    static final String REVIEW_URL = "reviewURL";

    private static final String TRUE = "true";

    private static final String USER = "user";

    private static final String DOCUMENT = "document";

    private static final String SPACE = "space";

    private static final String XWIKI_SPACE = "XWiki";

    private static final String ANTISPAM_SPACE = "AntiSpam";

    private static final String SUPERADMIN = "XWiki.superadmin";

    private static final String VIEWREV = "viewrev";

    private static final String HTML_LINK = "<a href=\"%s\">%s</a>";

    private static final EntityReference USER_CLASS_REFERENCE =
        new EntityReference("XWikiUsers", EntityType.DOCUMENT, new EntityReference(XWIKI_SPACE, EntityType.SPACE));

    /**
     * The filterable properties, with the event field they filter.
     */
    private static final Map<String, String> FILTERED_FIELDS = Map.of(PAGE, DOCUMENT, AUTHOR, USER, TYPE, TYPE,
        WIKI, WIKI);

    /**
     * The sortable properties, with the event field they sort.
     */
    private static final Map<String, String> SORTED_FIELDS = Map.of(DATE, DATE, PAGE, DOCUMENT, AUTHOR, USER,
        TYPE, TYPE);

    private static final String OPERATOR_CONTAINS = "contains";

    private static final String OPERATOR_EQUALS = "equals";

    private static final String OPERATOR_STARTS_WITH = "startsWith";

    private static final String OPERATOR_BETWEEN = "between";

    private static final String OPERATOR_BEFORE = "before";

    private static final String OPERATOR_AFTER = "after";

    @Inject
    private EventStore eventStore;

    @Inject
    private SpamCleaner cleaner;

    @Inject
    private UserTrustManager userTrustManager;

    @Inject
    private ContextualAuthorizationManager authorization;

    @Inject
    private EntityReferenceSerializer<String> serializer;

    @Inject
    private Provider<XWikiContext> contextProvider;

    @Override
    public Optional<Map<String, Object>> get(Object entryId)
    {
        return Optional.empty();
    }

    @Override
    public LiveData get(LiveDataQuery query) throws LiveDataException
    {
        // The changes include the spam to review: only the administrators of the main wiki see them.
        XWikiContext xcontext = this.contextProvider.get();
        if (!this.authorization.hasAccess(Right.ADMIN,
            new EntityReference(xcontext.getMainXWiki(), EntityType.WIKI)))
        {
            throw new LiveDataException("The recent changes are only displayed to the administrators.");
        }
        Map<String, Object> parameters = query.getSource() != null ? query.getSource().getParameters() : Map.of();
        SimpleEventQuery eventQuery = createQuery(query, parameters, xcontext);
        LiveData liveData = new LiveData();
        try (EventSearchResult result = this.eventStore.search(eventQuery)) {
            liveData.setCount(result.getTotalHits());
            Map<DocumentReference, String> badges = new HashMap<>();
            for (Event event : result.stream().toList()) {
                liveData.getEntries().add(toEntry(event, (String) parameters.get(REVIEW_URL), badges, xcontext));
            }
        } catch (Exception e) {
            throw new LiveDataException("Failed to get the recent changes.", e);
        }
        return liveData;
    }

    private SimpleEventQuery createQuery(LiveDataQuery query, Map<String, Object> parameters,
        XWikiContext xcontext) throws LiveDataException
    {
        SimpleEventQuery eventQuery = new SimpleEventQuery();
        String user = (String) parameters.get(USER);
        if (StringUtils.isNotBlank(user)) {
            // All the events of a user, of every application, which deleting the user deletes.
            eventQuery.eq(USER, user);
        } else {
            // The changes of the pages only, without the recording of the review, which doesn't need any review.
            eventQuery.eq("application", "xwiki");
            eventQuery.not().eq(DOCUMENT, xcontext.getMainXWiki() + ":AntiSpam.Code.ReviewState");
        }
        // Only the changes not reviewed yet.
        Date reviewedUpTo = parseDate(StringUtils.defaultString((String) parameters.get("reviewedUpTo")));
        if (reviewedUpTo != null) {
            eventQuery.after(reviewedUpTo);
        }
        if (TRUE.equals(parameters.get("filterUserPages"))) {
            eventQuery.not().eq(SPACE, XWIKI_SPACE);
        }
        if (TRUE.equals(parameters.get("filterAntispamPages"))) {
            // All the pages of the application: the AntiSpam space and the spaces below it.
            eventQuery.not().eq(SPACE, ANTISPAM_SPACE);
            eventQuery.not().startsWith(SPACE, ANTISPAM_SPACE + '.');
        }
        if (TRUE.equals(parameters.get("filterPlaygrounds"))) {
            eventQuery.not().eq(WIKI, "playground");
            eventQuery.not().eq(WIKI, "xclams");
        }
        if (TRUE.equals(parameters.get("filterKnownUsers"))) {
            try {
                List<DocumentReference> knownUsers = new ArrayList<>(this.cleaner.getKnownUserReferences());
                if (!knownUsers.isEmpty()) {
                    eventQuery.not().in(USER, knownUsers);
                }
            } catch (Exception e) {
                throw new LiveDataException("Failed to get the known users.", e);
            }
            // The superadmin user can be stored resolved on any wiki (see XWIKI-21651).
            eventQuery.not().endsWith(USER, SUPERADMIN);
        }
        List<LiveDataQuery.Filter> filters = query.getFilters() != null ? query.getFilters() : List.of();
        for (LiveDataQuery.Filter filter : filters) {
            addFilter(eventQuery, filter);
        }
        List<LiveDataQuery.SortEntry> sort = query.getSort() != null ? query.getSort() : List.of();
        for (LiveDataQuery.SortEntry sortEntry : sort) {
            String field = SORTED_FIELDS.get(sortEntry.getProperty());
            if (field != null) {
                eventQuery.addSort(field, sortEntry.isDescending() ? Order.DESC : Order.ASC);
            }
        }
        if (sort.isEmpty()) {
            eventQuery.addSort(DATE, Order.DESC);
        }
        eventQuery.setOffset(query.getOffset() != null ? query.getOffset() : 0);
        eventQuery.setLimit(query.getLimit() != null ? query.getLimit() : 15);
        return eventQuery;
    }

    private void addFilter(SimpleEventQuery eventQuery, LiveDataQuery.Filter filter)
    {
        // The conditions of the valid constraints, the others (e.g. an invalid date) being ignored.
        List<Consumer<SimpleEventQuery>> conditions = new ArrayList<>();
        for (LiveDataQuery.Constraint constraint : filter.getConstraints()) {
            if (constraint.getValue() != null && !String.valueOf(constraint.getValue()).isBlank()) {
                Consumer<SimpleEventQuery> condition = DATE.equals(filter.getProperty())
                    ? getDateCondition(constraint)
                    : getTextCondition(FILTERED_FIELDS.get(filter.getProperty()), constraint);
                if (condition != null) {
                    conditions.add(condition);
                }
            }
        }
        if (conditions.isEmpty()) {
            return;
        }
        eventQuery.open();
        for (int i = 0; i < conditions.size(); i++) {
            if (i > 0 && !filter.isMatchAll()) {
                eventQuery.or();
            }
            // Each condition in its own group, since the next OR only applies to the condition that follows it while
            // a condition can be made of several (e.g. a date range).
            eventQuery.open();
            conditions.get(i).accept(eventQuery);
            eventQuery.close();
        }
        eventQuery.close();
    }

    private Consumer<SimpleEventQuery> getTextCondition(String field, LiveDataQuery.Constraint constraint)
    {
        if (field == null) {
            return null;
        }
        String value = String.valueOf(constraint.getValue()).trim();
        String operator = StringUtils.defaultIfEmpty(constraint.getOperator(), OPERATOR_CONTAINS);
        if (OPERATOR_EQUALS.equals(operator)) {
            return eventQuery -> eventQuery.eq(field, value);
        } else if (OPERATOR_STARTS_WITH.equals(operator)) {
            return eventQuery -> eventQuery.startsWith(field, value);
        } else {
            return eventQuery -> eventQuery.contains(field, value);
        }
    }

    private Consumer<SimpleEventQuery> getDateCondition(LiveDataQuery.Constraint constraint)
    {
        String value = String.valueOf(constraint.getValue()).trim();
        String operator = StringUtils.defaultString(constraint.getOperator());
        Consumer<SimpleEventQuery> condition = null;
        if (OPERATOR_BETWEEN.equals(operator) && value.contains("/")) {
            Date start = parseDate(StringUtils.substringBefore(value, "/"));
            Date end = parseDate(StringUtils.substringAfter(value, "/"));
            if (start != null && end != null) {
                condition = eventQuery -> eventQuery.greaterOrEq(DATE, start).lessOrEq(DATE, end);
            } else if (start != null) {
                condition = eventQuery -> eventQuery.greaterOrEq(DATE, start);
            } else if (end != null) {
                condition = eventQuery -> eventQuery.lessOrEq(DATE, end);
            }
        } else {
            Date date = parseDate(value);
            if (date != null) {
                // After the date by default, e.g. the date until when the changes have been reviewed.
                condition = OPERATOR_BEFORE.equals(operator) ? eventQuery -> eventQuery.less(DATE, date)
                    : eventQuery -> eventQuery.greater(DATE, date);
            }
        }
        return condition;
    }

    /**
     * @param value a date, as a number of milliseconds or in ISO 8601
     * @return the date, {@code null} if the value isn't a date
     */
    static Date parseDate(String value)
    {
        Date date = null;
        if (StringUtils.isNumeric(value)) {
            date = new Date(Long.parseLong(value));
        } else if (!StringUtils.isBlank(value)) {
            try {
                date = Date.from(OffsetDateTime.parse(value).toInstant());
            } catch (DateTimeParseException e) {
                try {
                    date = Date.from(Instant.parse(value));
                } catch (DateTimeParseException e2) {
                    // Not a date.
                }
            }
        }
        return date;
    }

    private Map<String, Object> toEntry(Event event, String reviewURL, Map<DocumentReference, String> badges,
        XWikiContext xcontext) throws XWikiException
    {
        XWiki xwiki = xcontext.getWiki();
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put(ID, event.getId());
        // The date format is configured, and can hold literal text.
        entry.put(DATE, event.getDate() != null ? escape(xwiki.formatDate(event.getDate(), null, xcontext)) : "");
        String type = escape(StringUtils.defaultString(event.getType()));
        DocumentReference documentReference = event.getDocument();
        if (documentReference != null) {
            String label = escape(String.format("%s (v%s)", this.serializer.serialize(documentReference),
                event.getDocumentVersion()));
            if (xwiki.exists(documentReference, xcontext)) {
                String revision = "rev=" + event.getDocumentVersion();
                entry.put(PAGE, String.format(HTML_LINK,
                    escape(xwiki.getURL(documentReference, VIEWREV, revision, null, xcontext)), label));
                type = type + " · " + String.format(HTML_LINK, escape(xwiki.getURL(documentReference, VIEWREV,
                    "viewer=changes&rev2=" + event.getDocumentVersion(), null, xcontext)), "diff");
            } else {
                entry.put(PAGE, label);
            }
        } else {
            entry.put(PAGE, "");
        }
        entry.put(AUTHOR, displayUser(event.getUser(), badges, xcontext));
        entry.put(TYPE, type);
        entry.put(WIKI, escape(event.getWiki() != null ? event.getWiki().getName() : ""));
        // The page displaying the changes submits the selected ones.
        entry.put(SELECT, String.format("<input type=\"checkbox\" name=\"event\" value=\"%s\""
            + " aria-label=\"Select this change\"/>", escape(event.getId())));
        if (StringUtils.isNotEmpty(reviewURL) && event.getDate() != null) {
            entry.put(REVIEW_URL, String.format("%s%sreviewedUpTo=%d", reviewURL, reviewURL.contains("?") ? "&" : "?",
                event.getDate().getTime()));
        }
        return entry;
    }

    private String displayUser(DocumentReference userReference, Map<DocumentReference, String> badges,
        XWikiContext xcontext) throws XWikiException
    {
        if (userReference == null) {
            return "Guest";
        }
        XWiki xwiki = xcontext.getWiki();
        String label = escape(this.serializer.serialize(userReference));
        String html = xwiki.exists(userReference, xcontext)
            ? String.format(HTML_LINK, escape(xwiki.getURL(userReference, xcontext)), label) : label;
        return html + badges.computeIfAbsent(userReference, reference -> getBadge(reference, xcontext));
    }

    /**
     * @return whether the user is disabled or not trusted yet (see {@link UserTrustManager})
     */
    private String getBadge(DocumentReference userReference, XWikiContext xcontext)
    {
        String badge = "";
        try {
            BaseObject userObject =
                xcontext.getWiki().getDocument(userReference, xcontext).getXObject(USER_CLASS_REFERENCE);
            if (userObject == null) {
                // Not a user, e.g. a deleted one.
                badge = "";
            } else if (userObject.getIntValue("active") == 0) {
                badge = " <span class=\"antispam-badge antispam-badge-danger\">Disabled</span>";
            } else if (!this.userTrustManager.isTrustedUser(userReference, null)) {
                badge = " <span class=\"antispam-badge antispam-badge-warning\">Untrusted</span>";
            }
        } catch (Exception e) {
            // Display the user without the badge.
        }
        return badge;
    }

    private static String escape(String text)
    {
        return XMLUtils.escape(StringUtils.defaultString(text));
    }
}
