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

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import javax.inject.Inject;
import javax.inject.Provider;
import javax.inject.Singleton;

import org.apache.commons.lang3.StringUtils;
import org.apache.commons.lang3.Strings;
import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.contrib.antispam.SpamLog;
import org.xwiki.contrib.antispam.SpamLogEntry;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.DocumentReferenceResolver;
import org.xwiki.model.reference.EntityReference;
import org.xwiki.model.reference.EntityReferenceSerializer;
import org.xwiki.model.reference.SpaceReference;
import org.xwiki.model.reference.WikiReference;
import org.xwiki.query.Query;
import org.xwiki.query.QueryManager;
import org.xwiki.rendering.syntax.Syntax;
import org.xwiki.user.SuperAdminUserReference;

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.XWikiException;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;

/**
 * Stores each entry of the spam log in its own hidden page under the {@code AntiSpam.Code.SpamLog.WebHome} page of the
 * main wiki, which lists them, holding an {@code AntiSpam.Code.LogEntryClass} xobject. Pages of the
 * {@code AntiSpam.Code.SpamLog} space are never checked for spam, so logging spam cannot be considered as spam itself.
 *
 * @version $Id$
 * @since 1.14.0
 */
@Component
@Singleton
public class DefaultSpamLog implements SpamLog
{
    private static final String MAIN_WIKI = "xwiki";

    private static final SpaceReference CODE_SPACE_REFERENCE =
        new SpaceReference("Code", new SpaceReference("AntiSpam", new WikiReference(MAIN_WIKI)));

    private static final SpaceReference SPAM_LOG_SPACE_REFERENCE =
        new SpaceReference("SpamLog", CODE_SPACE_REFERENCE);

    /**
     * The entries of the spam log, to complete with the selected columns before and the conditions after.
     */
    private static final String FROM_ENTRIES = " from Document doc, doc.object(AntiSpam.Code.LogEntryClass) as entry "
        + "where doc.space = 'AntiSpam.Code.SpamLog'";

    private static final DocumentReference LOG_ENTRY_XCLASS_REFERENCE =
        new DocumentReference("LogEntryClass", CODE_SPACE_REFERENCE);

    private static final String DATE = "date";

    private static final String AUTHOR = "author";

    private static final String DOCUMENT = "document";

    private static final String IP = "ip";

    private static final String REASON = "reason";

    private static final String SOURCE = "source";

    private static final String USER_DISABLED = "userDisabled";

    private static final String ADDED_EARLIER = "addedEarlier";

    private static final String MATCHES = "matches";

    private static final String STATUS = "status";

    private static final String REVIEWER = "reviewer";

    private static final String REVIEW_DATE = "reviewDate";

    private static final String SINCE = "since";

    private static final String MATCH_SEPARATOR = " = [...";

    private static final String MATCH_END = "...]";

    private static final String NEW_LINE = "\n";

    private static final String NEW_LINE_MARKER = "<NL>";

    @Inject
    private Provider<XWikiContext> contextProvider;

    @Inject
    private EntityReferenceSerializer<String> entityReferenceSerializer;

    @Inject
    private DocumentReferenceResolver<String> documentReferenceResolver;

    @Inject
    private QueryManager queryManager;

    @Override
    public void log(SpamLogEntry entry) throws AntiSpamException
    {
        try {
            XWikiContext xcontext = this.contextProvider.get();
            XWikiDocument logDocument = getNewLogDocument(entry.getDate(), xcontext);
            logDocument.setHidden(true);
            logDocument.setSyntax(Syntax.PLAIN_1_0);
            BaseObject logObject = logDocument.newXObject(LOG_ENTRY_XCLASS_REFERENCE, xcontext);
            logObject.setDateValue(DATE, entry.getDate());
            logObject.setStringValue(AUTHOR, entry.getAuthorReference() == null ? ""
                : this.entityReferenceSerializer.serialize(entry.getAuthorReference()));
            logObject.setStringValue(DOCUMENT, this.entityReferenceSerializer.serialize(
                entry.getDocumentReference()));
            logObject.setStringValue(IP, StringUtils.defaultString(entry.getIP()));
            logObject.setStringValue(REASON, entry.getReason().name().toLowerCase(Locale.ROOT));
            logObject.setStringValue(SOURCE, entry.getSource().name().toLowerCase(Locale.ROOT));
            logObject.setIntValue(USER_DISABLED, entry.isUserDisabled() ? 1 : 0);
            logObject.setIntValue(ADDED_EARLIER, entry.isAddedEarlier() ? 1 : 0);
            logObject.setStringValue(STATUS, entry.getStatus().name().toLowerCase(Locale.ROOT));
            logObject.setLargeStringValue(MATCHES, serializeMatchedContent(entry.getMatchedContent()));
            if (entry.getReviewerReference() != null) {
                logObject.setStringValue(REVIEWER, this.entityReferenceSerializer.serialize(
                    entry.getReviewerReference()));
                logObject.setDateValue(REVIEW_DATE, entry.getDate());
            }
            // Set the author to be superadmin, so that the log can be written whatever the rights of the current user
            // (e.g. a spammer), and so that it's displayed as the author.
            logDocument.getAuthors().setEffectiveMetadataAuthor(SuperAdminUserReference.INSTANCE);
            logDocument.getAuthors().setOriginalMetadataAuthor(SuperAdminUserReference.INSTANCE);
            xcontext.getWiki().saveDocument(logDocument, "New spam log entry", true, xcontext);
        } catch (Exception e) {
            throw new AntiSpamException(String.format("Failed to log the spam found in [%s] from user [%s]",
                entry.getDocumentReference(), entry.getAuthorReference()), e);
        }
    }

    @Override
    public List<SpamLogEntry> getEntries(int offset, int limit, boolean toReviewOnly) throws AntiSpamException
    {
        StringBuilder statement = new StringBuilder("select doc.name" + FROM_ENTRIES);
        if (toReviewOnly) {
            statement.append(" and entry.status = 'to_review'");
        }
        statement.append(" order by entry.date desc, doc.name desc");
        try {
            XWikiContext xcontext = this.contextProvider.get();
            Query query = this.queryManager.createQuery(statement.toString(), Query.XWQL);
            query.setWiki(MAIN_WIKI);
            query.setOffset(offset);
            query.setLimit(limit);
            List<SpamLogEntry> entries = new ArrayList<>();
            for (Object documentName : query.execute()) {
                XWikiDocument logDocument = xcontext.getWiki().getDocument(
                    new DocumentReference((String) documentName, SPAM_LOG_SPACE_REFERENCE), xcontext);
                BaseObject logObject = logDocument.getXObject(LOG_ENTRY_XCLASS_REFERENCE);
                if (logObject != null) {
                    entries.add(toEntry(logObject));
                }
            }
            return entries;
        } catch (Exception e) {
            throw new AntiSpamException("Failed to read the spam log", e);
        }
    }

    @Override
    public long countEntries(Date since, SpamLogEntry.Source source, SpamLogEntry.Status status)
        throws AntiSpamException
    {
        StringBuilder statement = new StringBuilder("select count(doc.name)" + FROM_ENTRIES);
        Map<String, Object> parameters = new LinkedHashMap<>();
        if (since != null) {
            statement.append(" and entry.date >= :since");
            parameters.put(SINCE, since);
        }
        if (source != null) {
            statement.append(" and entry.source = :source");
            parameters.put(SOURCE, source.name().toLowerCase(Locale.ROOT));
        }
        if (status != null) {
            statement.append(" and entry.status = :status");
            parameters.put(STATUS, status.name().toLowerCase(Locale.ROOT));
        }
        try {
            Query query = this.queryManager.createQuery(statement.toString(), Query.XWQL);
            query.setWiki(MAIN_WIKI);
            parameters.forEach(query::bindValue);
            List<Object> results = query.execute();
            return results.isEmpty() ? 0 : ((Number) results.get(0)).longValue();
        } catch (Exception e) {
            throw new AntiSpamException("Failed to count the entries of the spam log", e);
        }
    }

    @Override
    public boolean hasEntry(DocumentReference documentReference, Date since) throws AntiSpamException
    {
        try {
            Query query = this.queryManager.createQuery("select doc.name" + FROM_ENTRIES
                + " and entry.document = :document and entry.date >= :since", Query.XWQL);
            query.setWiki(MAIN_WIKI);
            query.bindValue(DOCUMENT, this.entityReferenceSerializer.serialize(documentReference));
            query.bindValue(SINCE, since);
            query.setLimit(1);
            return !query.execute().isEmpty();
        } catch (Exception e) {
            throw new AntiSpamException(String.format("Failed to look for the spam logged for [%s]",
                documentReference), e);
        }
    }

    private SpamLogEntry toEntry(BaseObject logObject)
    {
        String author = logObject.getStringValue(AUTHOR);
        SpamLogEntry entry = new SpamLogEntry(logObject.getDateValue(DATE),
            StringUtils.isEmpty(author) ? null : this.documentReferenceResolver.resolve(author),
            this.documentReferenceResolver.resolve(logObject.getStringValue(DOCUMENT)),
            SpamLogEntry.Reason.valueOf(logObject.getStringValue(REASON).toUpperCase(Locale.ROOT)),
            SpamLogEntry.Source.valueOf(logObject.getStringValue(SOURCE).toUpperCase(Locale.ROOT)));
        entry.setIP(StringUtils.defaultIfEmpty(logObject.getStringValue(IP), null));
        entry.setUserDisabled(logObject.getIntValue(USER_DISABLED) != 0);
        entry.setAddedEarlier(logObject.getIntValue(ADDED_EARLIER) != 0);
        entry.setMatchedContent(parseMatchedContent(logObject.getLargeStringValue(MATCHES)));
        String status = logObject.getStringValue(STATUS);
        if (StringUtils.isNotEmpty(status)) {
            entry.setStatus(SpamLogEntry.Status.valueOf(status.toUpperCase(Locale.ROOT)));
        }
        return entry;
    }

    /**
     * @return a new document to store a log entry, named after the date of the entry so that the names sort by date
     */
    private XWikiDocument getNewLogDocument(Date date, XWikiContext xcontext) throws XWikiException
    {
        String baseName = String.format("Entry-%s", new SimpleDateFormat("yyyyMMdd-HHmmss-SSS", Locale.ROOT)
            .format(date));
        XWikiDocument logDocument = getDocument(new DocumentReference(baseName, SPAM_LOG_SPACE_REFERENCE), xcontext);
        // Several entries can be logged in the same millisecond, e.g. by a scan.
        for (int counter = 1; !logDocument.isNew(); counter++) {
            logDocument = getDocument(new DocumentReference(String.format("%s-%d", baseName, counter),
                SPAM_LOG_SPACE_REFERENCE), xcontext);
        }
        return logDocument;
    }

    private XWikiDocument getDocument(EntityReference reference, XWikiContext xcontext) throws XWikiException
    {
        return xcontext.getWiki().getDocument(reference, xcontext);
    }

    /**
     * Store one match per line, with the new lines of the matched text replaced by a marker.
     */
    private String serializeMatchedContent(Map<String, String> matchedContent)
    {
        StringBuilder builder = new StringBuilder();
        for (Map.Entry<String, String> match : matchedContent.entrySet()) {
            if (!builder.isEmpty()) {
                builder.append(NEW_LINE);
            }
            builder.append(removeNewLines(match.getKey())).append(MATCH_SEPARATOR)
                .append(removeNewLines(match.getValue())).append(MATCH_END);
        }
        return builder.toString();
    }

    private Map<String, String> parseMatchedContent(String serializedMatches)
    {
        Map<String, String> matchedContent = new LinkedHashMap<>();
        for (String line : StringUtils.split(StringUtils.defaultString(serializedMatches), NEW_LINE)) {
            String match = StringUtils.substringBefore(line, MATCH_SEPARATOR);
            String context = Strings.CS.removeEnd(StringUtils.substringAfter(line, MATCH_SEPARATOR), MATCH_END);
            matchedContent.put(match, context);
        }
        return matchedContent;
    }

    private String removeNewLines(String input)
    {
        return Strings.CS.replace(input, NEW_LINE, NEW_LINE_MARKER);
    }
}
