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

import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

import javax.inject.Inject;
import javax.inject.Named;
import javax.inject.Provider;

import org.apache.commons.lang3.Strings;
import org.apache.solr.client.solrj.response.QueryResponse;
import org.apache.solr.common.SolrDocument;
import org.apache.solr.common.SolrDocumentList;
import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.contrib.antispam.KeywordMatch;
import org.xwiki.contrib.antispam.SpamCheckerProtectionManager;
import org.xwiki.contrib.antispam.SpamLog;
import org.xwiki.contrib.antispam.SpamLogEntry;
import org.xwiki.contrib.antispam.internal.SpamScanJobStatus;
import org.xwiki.contrib.antispam.internal.SpamScanRequest;
import org.xwiki.job.AbstractJob;
import org.xwiki.job.Job;
import org.xwiki.job.event.status.JobStatus;
import org.xwiki.model.EntityType;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.DocumentReferenceResolver;
import org.xwiki.model.reference.EntityReference;
import org.xwiki.query.Query;
import org.xwiki.query.QueryException;
import org.xwiki.query.QueryManager;
import org.xwiki.search.solr.internal.api.SolrIndexer;

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.XWikiException;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;

/**
 * Scans pages for the spam that went through the checks done when saving them: content saved before a spam keyword
 * was added, or that no rule caught. Runs the same checks as on save and handles the spam found the same way: the
 * author is disabled unless protected, and the spam is logged. The spam of protected users, of users that don't exist
 * anymore, or that was already in the page before its last change (whose author didn't add it), is logged as to
 * review.
 * <p>
 * Scanning a page again doesn't log its spam again: the pages of disabled users are skipped, as well as the pages
 * whose spam has been logged since they were last modified. This allows scans to overlap.
 * <p>
 * The scan can also test spam keywords: it then only lists the pages matching them in its log, without disabling nor
 * logging anything, so that the keywords matching legitimate content can be fixed before being used.
 *
 * @version $Id$
 * @since 1.14.0
 */
@Component
@Named(SpamScanRequest.JOB_TYPE)
public class SpamScanJob extends AbstractJob<SpamScanRequest, SpamScanJobStatus>
{
    private static final int BATCH_SIZE = 100;

    private static final String XWIKI_SPACE = "XWiki";

    private static final EntityReference USER_XCLASS_REFERENCE =
        new EntityReference("XWikiUsers", EntityType.DOCUMENT, new EntityReference(XWIKI_SPACE, EntityType.SPACE));

    private static final long INDEXING_TIMEOUT = 60000L;

    private static final long INDEXING_WAIT = 100L;

    /**
     * The maximum number of pages matching the keywords recorded in the job status, which is kept in memory.
     */
    private static final int MAX_KEYWORD_MATCHES = 1000;

    @Inject
    private QueryManager queryManager;

    @Inject
    private SolrIndexer solrIndexer;

    @Inject
    private DocumentReferenceResolver<SolrDocument> solrDocumentReferenceResolver;

    @Inject
    private DocumentSpamDetector detector;

    @Inject
    private SpamCheckerProtectionManager protectionManager;

    @Inject
    private SpamCheckerModel model;

    @Inject
    private SpamLog spamLog;

    @Inject
    private Provider<XWikiContext> contextProvider;

    private int spamCount;

    /**
     * The spam found (when not testing keywords), to notify admins.
     */
    private final List<SpamLogEntry> spamFound = new ArrayList<>();

    @Inject
    private SpamScanNotifier notifier;

    /**
     * The spam keywords to test, or {@code null} when scanning the pages for spam.
     */
    private List<String> keywords;

    @Override
    public String getType()
    {
        return SpamScanRequest.JOB_TYPE;
    }

    @Override
    protected SpamScanJobStatus createNewStatus(SpamScanRequest request)
    {
        Job currentJob = this.jobContext.getCurrentJob();
        JobStatus currentJobStatus = currentJob != null ? currentJob.getStatus() : null;
        return new SpamScanJobStatus(getType(), request, currentJobStatus, this.observationManager,
            this.loggerManager);
    }

    @Override
    protected void runInternal() throws Exception
    {
        String testedKeywords = this.request.getTestedKeywords();
        if (testedKeywords != null) {
            this.keywords = this.model.parseKeywords(testedKeywords);
            if (!areValidKeywords(this.keywords)) {
                return;
            }
        } else if (!this.request.isSearch() && !this.model.iSpamCheckingActive()) {
            this.logger.info("Spam checking is not active, the pages are not scanned.");
            return;
        }

        XWikiContext xcontext = this.contextProvider.get();
        // The pages saved when handling spam (e.g. the profile of the user disabled) must not be checked for spam.
        xcontext.put(SimpleSpamCheckerListener.XCONTEXT_MARKER_KEY, true);
        // Scan as superadmin, so that the search returns all the pages whatever the user that started the scan (e.g.
        // the user of a scheduler job). Only code with Programming Rights can start the scan.
        DocumentReference userReference = xcontext.getUserReference();
        xcontext.setUserReference(new DocumentReference(xcontext.getMainXWiki(), XWIKI_SPACE, "superadmin"));
        try {
            waitForIndexing();
            scan(getFilterQuery(), xcontext);
            if (!this.request.isSearch()) {
                this.notifier.notify(this.spamFound);
            }
        } finally {
            xcontext.setUserReference(userReference);
            xcontext.remove(SimpleSpamCheckerListener.XCONTEXT_MARKER_KEY);
        }
    }

    /**
     * Report the keywords that are not valid regular expressions, since a single one would make the check of every
     * page fail without saying which keyword is wrong.
     *
     * @return {@code true} if all the keywords are valid regular expressions
     */
    private boolean areValidKeywords(List<String> keywords)
    {
        boolean valid = true;
        for (String keyword : keywords) {
            try {
                Pattern.compile(keyword);
            } catch (PatternSyntaxException e) {
                this.logger.error("The keyword [{}] is not a valid regular expression: {}", keyword,
                    e.getDescription());
                valid = false;
            }
        }
        if (!valid) {
            this.logger.error("No page has been checked. Please fix the keywords and test them again.");
        }
        return valid;
    }

    /**
     * Wait for the pages saved just before the scan to be indexed, so that they're scanned, but not forever since the
     * indexing queue of a busy wiki is rarely empty.
     */
    private void waitForIndexing() throws InterruptedException
    {
        long timeout = System.currentTimeMillis() + INDEXING_TIMEOUT;
        while (this.solrIndexer.getQueueSize() > 0 && System.currentTimeMillis() < timeout
            && !this.status.isCanceled())
        {
            Thread.sleep(INDEXING_WAIT);
        }
    }

    private String getFilterQuery()
    {
        StringBuilder filterQuery = new StringBuilder("type:DOCUMENT");
        if (this.request.isProfilesOnly()) {
            filterQuery.append(" AND class:XWiki.XWikiUsers");
        }
        Date since = this.request.getSince();
        if (since != null) {
            filterQuery.append(String.format(" AND date:[%s TO *]",
                DateTimeFormatter.ISO_INSTANT.format(since.toInstant())));
        }
        return filterQuery.toString();
    }

    private void scan(String filterQuery, XWikiContext xcontext) throws QueryException
    {
        int offset = 0;
        SolrDocumentList results = search(filterQuery, offset);
        this.progressManager.pushLevelProgress((int) results.getNumFound(), this);
        try {
            while (!results.isEmpty()) {
                for (SolrDocument result : results) {
                    this.progressManager.startStep(this);
                    if (this.status.isCanceled()) {
                        return;
                    }
                    scan(this.solrDocumentReferenceResolver.resolve(result), xcontext);
                }
                offset += results.size();
                results = search(filterQuery, offset);
            }
        } finally {
            this.progressManager.popLevelProgress(this);
            if (this.request.isSearch()) {
                this.logger.info("Scanned [{}] pages, the keywords match [{}] of them.", offset, this.spamCount);
            } else {
                this.logger.info("Scanned [{}] pages, found spam in [{}] of them.", offset, this.spamCount);
            }
        }
    }

    private SolrDocumentList search(String filterQuery, int offset) throws QueryException
    {
        Query query = this.queryManager.createQuery("*:*", "solr");
        query.bindValue("fq", filterQuery);
        // Sort on a field that doesn't change during the scan, to go through all the results.
        query.bindValue("sort", "id asc");
        query.setOffset(offset);
        query.setLimit(BATCH_SIZE);
        return ((QueryResponse) query.execute().get(0)).getResults();
    }

    private void scan(DocumentReference documentReference, XWikiContext xcontext)
    {
        if (!this.detector.isChecked(documentReference)) {
            return;
        }
        // Check the page in its wiki, as when it's saved, since each wiki can have its own spam keywords.
        String wikiId = xcontext.getWikiId();
        xcontext.setWikiId(documentReference.getWikiReference().getName());
        try {
            XWikiDocument document = xcontext.getWiki().getDocument(documentReference, xcontext);
            if (document.isNew()) {
                return;
            }
            DocumentReference authorReference = document.getAuthorReference();
            BaseObject userObject = getUserObject(authorReference, xcontext);
            // The spam of disabled users has already been handled, but it's still in the pages, which a search finds.
            if (this.request.isSearch()) {
                search(documentReference, document, authorReference);
            } else if (userObject != null && userObject.getIntValue("active") == 0) {
                return;
            } else if (!this.spamLog.hasEntry(documentReference, document.getDate())) {
                // Spam already logged is logged once.
                SpamLogEntry entry =
                    this.detector.detect(document, authorReference, null, SpamLogEntry.Source.SCAN);
                if (entry != null) {
                    handleSpam(entry, userObject != null);
                }
            }
        } catch (Exception e) {
            this.logger.error("Failed to scan [{}] for spam.", documentReference, e);
        } finally {
            xcontext.setWikiId(wikiId);
        }
    }

    private void search(DocumentReference documentReference, XWikiDocument document,
        DocumentReference authorReference) throws AntiSpamException
    {
        // The spam keywords of the wiki of the page, which is the current one, as when the page is saved.
        List<String> searchedKeywords = this.keywords != null ? this.keywords : this.model.getSpamKeywords();
        Map<String, String> matchedContent = this.detector.matchKeywords(document, searchedKeywords);
        if (!matchedContent.isEmpty()) {
            this.spamCount++;
            if (this.spamCount <= MAX_KEYWORD_MATCHES) {
                this.status.addKeywordMatch(new KeywordMatch(documentReference, authorReference, matchedContent));
            } else if (this.spamCount == MAX_KEYWORD_MATCHES + 1) {
                this.logger.warn("Only the first [{}] pages matching the keywords are listed.", MAX_KEYWORD_MATCHES);
            }
            StringBuilder matches = new StringBuilder();
            for (Map.Entry<String, String> match : matchedContent.entrySet()) {
                matches.append(" [").append(match.getKey()).append(" = [...")
                    .append(Strings.CS.replace(match.getValue(), "\n", "<NL>")).append("...]]");
            }
            this.logger.info("The keywords match [{}], last modified by [{}]:{}", documentReference, authorReference,
                matches);
        }
    }

    private BaseObject getUserObject(DocumentReference userReference, XWikiContext xcontext)
        throws XWikiException
    {
        return userReference == null ? null
            : xcontext.getWiki().getDocument(userReference, xcontext).getXObject(USER_XCLASS_REFERENCE);
    }

    private void handleSpam(SpamLogEntry entry, boolean userExists) throws AntiSpamException
    {
        this.spamCount++;
        DocumentReference authorReference = entry.getAuthorReference();
        boolean disable = userExists && !entry.isAddedEarlier()
            && !this.protectionManager.isProtectedUser(authorReference, entry.getDocumentReference());
        if (disable) {
            this.model.disableUser(authorReference);
            this.model.logDisabledUser(authorReference);
            this.logger.warn("Found spam in [{}]: user [{}] has been disabled.", entry.getDocumentReference(),
                authorReference);
        } else if (entry.isAddedEarlier()) {
            this.logger.warn("Found spam in [{}], which needs a review since it was already there before the last "
                + "change, made by [{}].", entry.getDocumentReference(), authorReference);
        } else {
            this.logger.warn("Found spam in [{}], which needs a review since user [{}] cannot be disabled.",
                entry.getDocumentReference(), authorReference);
        }
        entry.setUserDisabled(disable);
        this.spamLog.log(entry);
        this.spamFound.add(entry);
    }
}
