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

import java.lang.reflect.Type;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Collections;
import java.util.Collection;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

import javax.inject.Inject;
import javax.inject.Named;
import javax.inject.Provider;
import javax.inject.Singleton;

import org.apache.solr.client.solrj.response.QueryResponse;
import org.apache.solr.common.SolrDocument;
import org.suigeneris.jrcs.rcs.Version;
import org.xwiki.component.annotation.Component;
import org.xwiki.component.manager.ComponentLookupException;
import org.xwiki.component.manager.ComponentManager;
import org.xwiki.component.util.DefaultParameterizedType;
import org.xwiki.contrib.antispam.AuthorChanges;
import org.xwiki.contrib.antispam.MatchingReference;
import org.xwiki.contrib.antispam.SpamCheckerProtectionManager;
import org.xwiki.contrib.antispam.SpamCleaner;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.contrib.antispam.UserTrustManager;
import org.xwiki.contrib.antispam.internal.AntiSpamBeginFoldEvent;
import org.xwiki.contrib.antispam.internal.AntiSpamEndFoldEvent;
import org.xwiki.eventstream.Event;
import org.xwiki.eventstream.EventSearchResult;
import org.xwiki.eventstream.EventStore;
import org.xwiki.eventstream.query.SimpleEventQuery;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.DocumentReferenceResolver;
import org.xwiki.model.reference.EntityReferenceSerializer;
import org.xwiki.model.reference.WikiReference;
import org.xwiki.observation.ObservationManager;
import org.xwiki.query.Query;
import org.xwiki.query.QueryException;
import org.xwiki.query.QueryManager;
import org.xwiki.query.solr.internal.SolrQueryExecutor;
import org.xwiki.search.solr.internal.api.FieldUtils;
import org.xwiki.search.solr.internal.api.SolrIndexer;
import org.xwiki.user.group.GroupException;
import org.xwiki.user.group.GroupManager;
import org.xwiki.wiki.descriptor.WikiDescriptor;
import org.xwiki.wiki.descriptor.WikiDescriptorManager;
import org.xwiki.wiki.manager.WikiManagerException;

import com.xpn.xwiki.XWiki;
import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.criteria.api.XWikiCriteriaService;
import com.xpn.xwiki.criteria.impl.PeriodFactory;
import com.xpn.xwiki.criteria.impl.RangeFactory;
import com.xpn.xwiki.criteria.impl.RevisionCriteria;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.doc.XWikiDocumentArchive;
import com.xpn.xwiki.doc.rcs.XWikiRCSNodeInfo;

@Component
@Singleton
public class DefaultSpamCleaner implements SpamCleaner
{
    private static final long DAY = 24L * 60 * 60 * 1000;

    /**
     * The maximum number of pages cleaned when purging a spammer, as when cleaning the results of a search on the
     * AntiSpam home page.
     */
    private static final int MAX_PURGED_DOCUMENTS = 500;

    private static final int EVENT_BATCH_SIZE = 500;

    private static final int MAX_EVENT_BATCHES = 100;

    /**
     * The maximum number of page change events (outside the profile of the user) whose page is checked for existence,
     * each check costing a database lookup. A user with more events, whose checked pages are all deleted, is kept: the
     * pages of the other events may still exist.
     */
    private static final int MAX_CHECKED_EVENTS = 100;

    private static final String AUTHORS_PARAMETER = "authors";

    /**
     * The users among the passed names still disabled whose profile hasn't been modified since the given date, i.e.
     * since they've been disabled (re-enabling a user modifies its profile, and a disabled user cannot modify it).
     */
    private static final String DISABLED_USERS_QUERY = "select doc.fullName from Document doc, "
        + "doc.object(XWiki.XWikiUsers) as user where user.active = 0 and doc.date < :date "
        + "and doc.fullName in (:names)";

    /**
     * The number of users disabled as spammers looked for by each query, which lists them: the list of disabled users
     * grows with the spam received, and databases limit the number of parameters of a query.
     */
    private static final int DISABLED_USERS_BATCH_SIZE = 500;

    /**
     * The pages holding a revision of the author, with their locale: each translation is its own document, sharing the
     * page name.
     */
    private static final String REVISIONS_QUERY = "select distinct doc.fullName, doc.language from XWikiDocument doc, "
        + "XWikiRCSNodeInfo rcs where rcs.id.docId = doc.id and rcs.author in (:authors)";

    /**
     * Among the given pages, the ones in which someone else saved a revision after a revision of the author, or at the
     * same time (the dates of the revisions being stored with a limited precision).
     */
    private static final String CHANGED_AFTERWARDS_QUERY = "select distinct doc.fullName from XWikiDocument doc, "
        + "XWikiRCSNodeInfo rcs, XWikiRCSNodeInfo other where rcs.id.docId = doc.id and other.id.docId = doc.id "
        + "and doc.fullName in (:pages) and rcs.author in (:authors) and other.author not in (:authors) "
        + "and other.date >= rcs.date";

    /**
     * Among the given pages, the ones holding a revision of someone else than the author: removing the revisions of
     * the author reverts them instead of deleting them. The revisions of the translations of a page count too, since
     * they share its full name.
     */
    private static final String OTHER_AUTHORS_QUERY = "select distinct doc.fullName from XWikiDocument doc, "
        + "XWikiRCSNodeInfo other where other.id.docId = doc.id and doc.fullName in (:pages) "
        + "and other.author not in (:authors)";

    private static final String PAGES_PARAMETER = "pages";

    @Inject
    private QueryManager queryManager;

    @Inject
    @Named("current")
    private DocumentReferenceResolver<String> currentDocumentReferenceResolver;

    @Inject
    @Named("context")
    private Provider<ComponentManager> contextComponentManagerProvider;

    @Inject
    private SolrIndexer solrIndexer;

    @Inject
    @Named("user")
    private DocumentReferenceResolver<String> userDocumentReferenceResolver;

    @Inject
    private EntityReferenceSerializer<String> entityReferenceSerializer;

    @Inject
    @Named("compactwiki")
    private EntityReferenceSerializer<String> compactWikiSerializer;

    @Inject
    @Named("local")
    private EntityReferenceSerializer<String> localSerializer;

    @Inject
    private Provider<XWikiContext> contextProvider;

    @Inject
    private ObservationManager observationManager;

    @Inject
    private UserTrustManager userTrustManager;

    @Inject
    private SpamCheckerModel model;

    @Inject
    private GroupManager groupManager;

    @Inject
    private SpamCheckerProtectionManager protectionManager;

    @Inject
    private WikiDescriptorManager wikiDescriptorManager;

    @Inject
    private EventStore eventStore;

    @Override
    public List<MatchingReference> getMatchingDocuments(String solrQueryString, int nb, int offset)
        throws AntiSpamException
    {
        List<MatchingReference> matchingReferences = new ArrayList<>();

        try {
            waitForSolrIndexing();

            Query query = this.queryManager.createQuery(solrQueryString + " AND -id:xwiki\\:AntiSpam.*_*",
                SolrQueryExecutor.SOLR);
            query.setLimit(nb);
            query.setOffset(offset);
            query.bindValue("fq", "type:DOCUMENT");
            QueryResponse queryResponse = (QueryResponse) query.execute().get(0);
            ComponentManager componentManager = this.contextComponentManagerProvider.get();
            for (SolrDocument solrDocument : queryResponse.getResults()) {
                MatchingReference matchingReference = new MatchingReference(
                    resolveSolrDocument(solrDocument, componentManager),
                    this.userDocumentReferenceResolver.resolve((String) solrDocument.get(FieldUtils.AUTHOR)));
                matchingReferences.add(matchingReference);
            }
        } catch (Exception e) {
            throw new AntiSpamException(String.format("Failed to find documents matching [%s]", solrQueryString), e);
        }

        return matchingReferences;
    }

    @Override
    public Set<DocumentReference> getDocumentsForAuthor(DocumentReference authorReference, int nb, int offset)
        throws AntiSpamException
    {
        Set<DocumentReference> references = new TreeSet<>();

        try {
            waitForSolrIndexing();

            Query query = this.queryManager.createQuery("*:* AND -id:xwiki\\:AntiSpam.*_*", SolrQueryExecutor.SOLR);
            query.setLimit(nb);
            query.setOffset(offset);
            String authorAsString = this.entityReferenceSerializer.serialize(authorReference);
            query.bindValue("fq", String.format("type:DOCUMENT AND (author:\"%s\" OR creator:\"%s\")",
                authorAsString, authorAsString));
            QueryResponse queryResponse = (QueryResponse) query.execute().get(0);
            ComponentManager componentManager = this.contextComponentManagerProvider.get();
            for (SolrDocument solrDocument : queryResponse.getResults()) {
                references.add(resolveSolrDocument(solrDocument, componentManager));
            }
        } catch (Exception e) {
            throw new AntiSpamException(String.format("Failed to find documents for author [%s]", authorReference), e);
        }

        return references;
    }

    @Override
    public void cleanDocument(DocumentReference documentReference, Collection<DocumentReference> authorReferences,
        boolean skipActivityStream) throws AntiSpamException
    {
        // Extra safety: exclude protected users (admins, etc) from the author reference list since we don't want to
        // delete edits by important users by mistake. For example, it's easy for an admin to edit a document in which
        // someone had added a spam keyword (without seeing it), and then when cleaning up, the last author would be
        // associated with a content with spam and thus will have its edit removed.
        List<DocumentReference> filteredAuthorReferences = new ArrayList<>();
        for (DocumentReference authorReference : authorReferences) {
            if (!this.protectionManager.isProtectedUser(authorReference, documentReference)) {
                filteredAuthorReferences.add(authorReference);
            }
        }

        clean(skipActivityStream, () -> {
            try {
                // (Performance optimization) Check if the document has more than 1 revision and if not then simply
                // delete the document. This is because getting the full revision list could take a lot of time if
                // a document has a lot of revisions.
                XWikiContext xcontext = this.contextProvider.get();
                XWiki xwiki = xcontext.getWiki();
                XWikiDocument document = xwiki.getDocument(documentReference, xcontext);
                if (hasSeveralRevisions(document, xwiki, xcontext)) {
                    deleteRevisions(filteredAuthorReferences, document, xwiki, xcontext);
                } else {
                    // Simply delete the document from all its translations but don't put it in the trash since we don't
                    // want spam to go in the trash
                    // Note: We perform an extra check to be sure we're deleting the right document...
                    if (filteredAuthorReferences.contains(document.getAuthorReference())) {
                        xwiki.deleteAllDocuments(document, false, xcontext);
                    }
                }
            } catch (Exception e) {
                throw new AntiSpamException(String.format(
                    "Failed to clean document [%s] of changes made by author [%s]",
                    documentReference, filteredAuthorReferences), e);
            }
        });
    }

    @Override
    public List<DocumentReference> getInactiveAuthors(int elapsedDays, boolean cleanAuthorsWithAvatars, int count)
        throws AntiSpamException
    {
        try {
            return getAuthorsWithoutActivity(getInactiveAuthorCandidates(elapsedDays, cleanAuthorsWithAvatars), count);
        } catch (Exception e) {
            throw new AntiSpamException("Failed to find inactive users", e);
        }
    }

    @Override
    public List<DocumentReference> getDisabledSpammers(int elapsedDays) throws AntiSpamException
    {
        List<DocumentReference> spammerReferences = new ArrayList<>();
        for (DocumentReference userReference : getDisabledSpammerCandidates(elapsedDays)) {
            if (!this.protectionManager.isProtectedUser(userReference, null)) {
                spammerReferences.add(userReference);
            }
        }
        return spammerReferences;
    }

    @Override
    public long countDisabledSpammers(int elapsedDays) throws AntiSpamException
    {
        return getDisabledSpammerCandidates(elapsedDays).size();
    }

    /**
     * @return the users disabled by the spam checker (not the ones disabled by admins) who are still disabled and
     *     whose profile hasn't been modified for the passed number of days, protected or not: only the users listed
     *     as spammers are looked for, since the users disabled for other reasons, such as the ones who haven't
     *     validated their email address, can be many more
     */
    private List<DocumentReference> getDisabledSpammerCandidates(int elapsedDays) throws AntiSpamException
    {
        List<DocumentReference> userReferences = new ArrayList<>();
        // Only the users disabled by the spam checker, not the ones disabled by admins.
        Set<DocumentReference> spammerReferences = new HashSet<>();
        for (String spammer : this.model.getDisabledUsers()) {
            spammerReferences.add(this.userDocumentReferenceResolver.resolve(spammer));
        }
        if (spammerReferences.isEmpty()) {
            return userReferences;
        }
        try {
            List<String> names = new ArrayList<>(spammerReferences.stream()
                .map(this.localSerializer::serialize).collect(Collectors.toCollection(TreeSet::new)));
            Date date = new Date(System.currentTimeMillis() - elapsedDays * DAY);
            for (int start = 0; start < names.size(); start += DISABLED_USERS_BATCH_SIZE) {
                // The query is run on the main wiki, where the application keeps its lists.
                Query query = this.queryManager.createQuery(DISABLED_USERS_QUERY, Query.XWQL);
                query.setWiki(this.contextProvider.get().getMainXWiki());
                query.bindValue("date", date);
                query.bindValue("names", names.subList(start, Math.min(start + DISABLED_USERS_BATCH_SIZE,
                    names.size())));
                for (String user : query.<String>execute()) {
                    // The database may compare the names ignoring their case, and the users of other wikis listed as
                    // spammers have the same names as the users of the main wiki: only the listed users are kept.
                    DocumentReference userReference = this.userDocumentReferenceResolver.resolve(user);
                    if (spammerReferences.contains(userReference)) {
                        userReferences.add(userReference);
                    }
                }
            }
        } catch (Exception e) {
            throw new AntiSpamException("Failed to find the users disabled as spammers", e);
        }
        return userReferences;
    }

    @Override
    public AuthorChanges getChanges(DocumentReference authorReference, int limit) throws AntiSpamException
    {
        if (limit <= 0) {
            return new AuthorChanges(Collections.emptySet(), Collections.emptySet());
        }
        // One more page than asked is looked for in each source, since their profile is found too and removed.
        int queryLimit = limit + 1;
        Set<DocumentReference> changedDocuments = new TreeSet<>();
        Set<DocumentReference> documentsChangedAfterwards = new TreeSet<>();
        Set<DocumentReference> deletableDocuments = new TreeSet<>();
        // Whether a source returned as many results as asked, so that it may have left some pages out.
        boolean sourceFull = false;
        try {
            Set<DocumentReference> documentsWithRevisions = new TreeSet<>();
            Set<DocumentReference> documentsWithOtherAuthors = new TreeSet<>();
            for (String wiki : this.wikiDescriptorManager.getAllIds()) {
                // The revision authors are serialized relatively to the wiki of the page.
                List<String> authors = new ArrayList<>();
                authors.add(this.entityReferenceSerializer.serialize(authorReference));
                if (wiki.equals(authorReference.getWikiReference().getName())) {
                    authors.add(this.compactWikiSerializer.serialize(authorReference, authorReference));
                }
                sourceFull |= getRevisionChanges(wiki, authors, queryLimit, documentsWithRevisions,
                    documentsChangedAfterwards, documentsWithOtherAuthors);
            }
            changedDocuments.addAll(documentsWithRevisions);
            // Removing all the revisions of a page deletes it.
            documentsWithRevisions.stream().filter(reference -> !documentsWithOtherAuthors.contains(reference))
                .forEach(deletableDocuments::add);
            // The pages they created or changed last, and the pages of their events, in case the revisions are gone.
            Set<DocumentReference> documentsWithoutRevisions = new TreeSet<>();
            Set<DocumentReference> authoredDocuments = getDocumentsForAuthor(authorReference, queryLimit, 0);
            documentsWithoutRevisions.addAll(authoredDocuments);
            sourceFull |= authoredDocuments.size() >= queryLimit;
            sourceFull |= getEventDocuments(authorReference, queryLimit, documentsWithoutRevisions) >= queryLimit;
            documentsWithoutRevisions.removeAll(documentsWithRevisions);
            XWikiContext xcontext = this.contextProvider.get();
            for (DocumentReference documentReference : documentsWithoutRevisions) {
                XWikiDocument document = xcontext.getWiki().getDocument(documentReference, xcontext);
                if (!document.isNew()) {
                    changedDocuments.add(documentReference);
                    // Without their revisions, only the pages they changed last can be cleaned, which deletes the
                    // pages without any other revision, as cleanDocument does. A page whose revisions were left out
                    // by the limit of the revisions query is counted as reverted even if all its revisions are theirs,
                    // in which case cleaning it deletes it: the limit is reported then.
                    if (!authorReference.equals(document.getAuthorReference())) {
                        documentsChangedAfterwards.add(documentReference);
                    } else if (!hasSeveralRevisions(document, xcontext.getWiki(), xcontext)) {
                        deletableDocuments.add(documentReference);
                    }
                }
            }
        } catch (Exception e) {
            throw new AntiSpamException(String.format("Failed to find the pages changed by [%s]", authorReference),
                e);
        }
        changedDocuments.remove(authorReference);
        documentsChangedAfterwards.remove(authorReference);
        changedDocuments.removeAll(documentsChangedAfterwards);
        // Some pages may be left out when a source returned as many results as asked (each source looks for one more
        // than asked, since the profile is found too, but the translations of a page take results too), or when more
        // pages than asked are found.
        boolean limitReached =
            sourceFull || changedDocuments.size() > limit || documentsChangedAfterwards.size() > limit;
        return new AuthorChanges(limit(changedDocuments, limit), deletableDocuments,
            limit(documentsChangedAfterwards, limit), limitReached);
    }

    /**
     * Find the pages of a wiki holding revisions of the author, among them the ones that someone else changed
     * afterwards, and the ones holding revisions of someone else. The translations are counted as changed afterwards,
     * their revisions being cleaned by hand.
     */
    private boolean getRevisionChanges(String wiki, List<String> authors, int limit,
        Set<DocumentReference> documentsWithRevisions, Set<DocumentReference> documentsChangedAfterwards,
        Set<DocumentReference> documentsWithOtherAuthors) throws QueryException
    {
        Query query = this.queryManager.createQuery(REVISIONS_QUERY, Query.HQL);
        query.setWiki(wiki);
        query.bindValue(AUTHORS_PARAMETER, authors);
        query.setLimit(limit);
        WikiReference wikiReference = new WikiReference(wiki);
        Set<String> pages = new HashSet<>();
        List<Object[]> rows = query.execute();
        for (Object[] row : rows) {
            String fullName = (String) row[0];
            pages.add(fullName);
            DocumentReference documentReference = this.currentDocumentReferenceResolver.resolve(fullName,
                wikiReference);
            documentsWithRevisions.add(documentReference);
            if (row[1] != null && !((String) row[1]).isEmpty()) {
                documentsChangedAfterwards.add(documentReference);
            }
        }
        if (!pages.isEmpty()) {
            Query afterwardsQuery = this.queryManager.createQuery(CHANGED_AFTERWARDS_QUERY, Query.HQL);
            afterwardsQuery.setWiki(wiki);
            afterwardsQuery.bindValue(AUTHORS_PARAMETER, authors);
            afterwardsQuery.bindValue(PAGES_PARAMETER, new ArrayList<>(pages));
            for (String fullName : afterwardsQuery.<String>execute()) {
                documentsChangedAfterwards.add(this.currentDocumentReferenceResolver.resolve(fullName, wikiReference));
            }
            Query otherAuthorsQuery = this.queryManager.createQuery(OTHER_AUTHORS_QUERY, Query.HQL);
            otherAuthorsQuery.setWiki(wiki);
            otherAuthorsQuery.bindValue(AUTHORS_PARAMETER, authors);
            otherAuthorsQuery.bindValue(PAGES_PARAMETER, new ArrayList<>(pages));
            for (String fullName : otherAuthorsQuery.<String>execute()) {
                documentsWithOtherAuthors.add(this.currentDocumentReferenceResolver.resolve(fullName, wikiReference));
            }
        }
        return rows.size() >= limit;
    }

    private Set<DocumentReference> limit(Set<DocumentReference> references, int limit)
    {
        return references.stream().limit(limit).collect(Collectors.toCollection(TreeSet::new));
    }

    /**
     * Add the pages of the events of the author to the given set.
     *
     * @return the number of events found
     */
    private int getEventDocuments(DocumentReference authorReference, int limit, Set<DocumentReference> references)
        throws AntiSpamException
    {
        SimpleEventQuery query = new SimpleEventQuery(0, limit);
        query.eq(Event.FIELD_USER, this.entityReferenceSerializer.serialize(authorReference));
        try (EventSearchResult result = this.eventStore.search(query)) {
            List<Event> events = result.stream().toList();
            events.stream().map(Event::getDocument).filter(Objects::nonNull).forEach(references::add);
            return events.size();
        } catch (Exception e) {
            throw new AntiSpamException(String.format("Failed to find the events of [%s]", authorReference), e);
        }
    }

    @Override
    public boolean purgeAuthor(DocumentReference authorReference) throws AntiSpamException
    {
        if (this.protectionManager.isProtectedUser(authorReference, null)) {
            return false;
        }
        // The pages that someone else changed afterwards are left untouched: removing the revisions of the spammer
        // wouldn't remove their spam from the later revisions.
        for (DocumentReference documentReference : getChanges(authorReference, MAX_PURGED_DOCUMENTS)
            .getCleanableDocuments()) {
            cleanDocument(documentReference, Collections.singletonList(authorReference), true);
        }
        clean(true, () -> {
            try {
                XWikiContext xcontext = this.contextProvider.get();
                XWikiDocument userDocument = xcontext.getWiki().getDocument(authorReference, xcontext);
                if (!userDocument.isNew()) {
                    // Not to the recycle bin, which would keep the spam in the history of the profile.
                    xcontext.getWiki().deleteAllDocuments(userDocument, false, xcontext);
                }
            } catch (Exception e) {
                throw new AntiSpamException(String.format("Failed to delete user [%s]", authorReference), e);
            }
        });
        deleteEvents(authorReference);
        this.model.removeDisabledUsers(Collections.singletonList(authorReference));
        return true;
    }

    @Override
    public boolean hasContributedOutsideProfile(DocumentReference authorReference) throws AntiSpamException
    {
        if (hasChangedExistingPageOutsideProfile(authorReference)) {
            return true;
        }
        // The events may have been deleted, or not recorded, e.g. for pages imported or created by scripts.
        return !getChanges(authorReference, 1).isEmpty();
    }

    /**
     * Only the events of the pages that still exist are counted, since purging the user cannot delete content from
     * the others.
     */
    private boolean hasChangedExistingPageOutsideProfile(DocumentReference authorReference) throws AntiSpamException
    {
        String serializedAuthorReference = this.entityReferenceSerializer.serialize(authorReference);
        SimpleEventQuery query = new SimpleEventQuery(0, MAX_CHECKED_EVENTS);
        // Only the page changes, as for the trusted users.
        query.eq(Event.FIELD_APPLICATION, "xwiki");
        query.in(Event.FIELD_TYPE, "create", "update", "delete");
        query.eq(Event.FIELD_USER, serializedAuthorReference);
        query.not().eq(Event.FIELD_DOCUMENT, serializedAuthorReference);
        try (EventSearchResult result = this.eventStore.search(query)) {
            XWikiContext xcontext = this.contextProvider.get();
            Set<DocumentReference> checkedReferences = new HashSet<>();
            for (Event event : result.stream().toList()) {
                DocumentReference documentReference = event.getDocument();
                if (documentReference != null && checkedReferences.add(documentReference)
                    && xcontext.getWiki().exists(documentReference, xcontext))
                {
                    return true;
                }
            }
            // The pages of the events left out may still exist.
            return result.getTotalHits() > MAX_CHECKED_EVENTS;
        } catch (Exception e) {
            throw new AntiSpamException(String.format("Failed to find the pages changed by [%s]", authorReference),
                e);
        }
    }

    private void deleteEvents(DocumentReference authorReference) throws AntiSpamException
    {
        String serializedAuthorReference = this.entityReferenceSerializer.serialize(authorReference);
        try {
            // Delete the events by batches, until there's none left. The number of batches is bounded so that an event
            // that cannot be deleted doesn't make the purge loop forever.
            for (int i = 0; i < MAX_EVENT_BATCHES; i++) {
                SimpleEventQuery query = new SimpleEventQuery(0, EVENT_BATCH_SIZE);
                query.eq(Event.FIELD_USER, serializedAuthorReference);
                List<Event> events;
                try (EventSearchResult result = this.eventStore.search(query)) {
                    events = result.stream().toList();
                }
                if (events.isEmpty()) {
                    break;
                }
                for (Event event : events) {
                    this.eventStore.deleteEvent(event).get();
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AntiSpamException(String.format("Interrupted while deleting the events of [%s]",
                authorReference), e);
        } catch (Exception e) {
            throw new AntiSpamException(String.format("Failed to delete the events of [%s]", authorReference), e);
        }
    }

    @Override
    public Set<DocumentReference> getKnownUserReferences() throws AntiSpamException
    {
        Set<DocumentReference> knownUserReferences = new HashSet<>();

        // Get all users from the known user list.
        List<String> knownUsers = new ArrayList<>(this.model.getKnownUsers());
        knownUsers.add("xwiki:XWiki.superadmin");
        for (String authorReferenceString : knownUsers) {
            knownUserReferences.add(this.userDocumentReferenceResolver.resolve(authorReferenceString));
        }

        // Get all users from the known group list.
        List<String> knownGroups = new ArrayList<>(this.model.getKnownGroups());
        knownGroups.add("xwiki:XWiki.XWikiAdminGroup");
        for (String groupReferenceString : knownGroups) {
            // Find all users from that group
            DocumentReference groupReference = this.userDocumentReferenceResolver.resolve(groupReferenceString);
            try {
                knownUserReferences.addAll(this.groupManager.getMembers(groupReference, true));
            } catch (GroupException e) {
                throw new AntiSpamException(
                    String.format("Failure to get users from group [%s]", groupReferenceString), e);
            }
        }

        return knownUserReferences;
    }

    private List<DocumentReference> getAuthorsWithoutActivity(List<DocumentReference> authorReferences, int count)
        throws Exception
    {
        List<DocumentReference> filteredAuthorReferences = new ArrayList<>();
        int counter = 0;
        for (DocumentReference authorReference : authorReferences) {
            // Has the author done at least one change in the whole wiki or wiki farm?
            if (!this.userTrustManager.hasContributed(authorReference, 1)
                && !this.protectionManager.isProtectedUser(authorReference, null))
            {
                filteredAuthorReferences.add(authorReference);
                counter++;
            }
            if (counter == count) {
                break;
            }
        }
        return filteredAuthorReferences;
    }

    private List<DocumentReference> getInactiveAuthorCandidates(int elapsedDays, boolean cleanAuthorsWithAvatars)
        throws Exception
    {
        List<DocumentReference> candidates = new ArrayList<>();
        String avatarClause = cleanAuthorsWithAvatars ? "" : "and user.avatar = ''";
        // Notes:
        // - We exclude users with OIDC xobjects since these users are created for logging on the forum for example
        //   and may not be active on the wiki itself.
        // - We try to exclude users who are watching pages or set up some notifications as it could be a valid use
        //   case to just register to do that. Note that the code below doesn't catch all cases since nowadays, watching
        //   pages configuration is stored elsewhere (see http://tinyurl.com/mrys72fn).
        // - We also exclude wiki owners.
        Query query = this.queryManager.createQuery("from doc.object(XWiki.XWikiUsers) as user "
            + "where doc.date < :date "
            + avatarClause
            + "and doc.fullName not in (select distinct obj2.name from BaseObject as obj2 where "
                + "obj2.className = 'XWiki.OIDC.ConsentClass')"
            + "and doc.fullName not in (select distinct obj3.name from BaseObject as obj3 where "
                + "obj3.className = 'XWiki.WatchListClass')"
            + "and doc.fullName not in (select distinct obj4.name from BaseObject as obj4 where "
                + "obj4.className = 'XWiki.Notifications.Code.NotificationPreferenceClass')",
            Query.XWQL);
        query.bindValue("date", getDateMinusDays(elapsedDays));
        List<DocumentReference> wikiOwners = getWikiOwners();
        for (String authorReferenceString : query.<String>execute()) {
            DocumentReference authorReference = this.userDocumentReferenceResolver.resolve(authorReferenceString);
            if (!wikiOwners.contains(authorReference)) {
                candidates.add(authorReference);
            }
        }
        return candidates;
    }

    private List<DocumentReference> getWikiOwners() throws WikiManagerException
    {
        List<DocumentReference> wikiOwners = new ArrayList<>();
        for (WikiDescriptor descriptor : this.wikiDescriptorManager.getAll()) {
            wikiOwners.add(this.userDocumentReferenceResolver.resolve(descriptor.getOwnerId()));
        }
        return wikiOwners;
    }

    private Date getDateMinusDays(int elapsedDays)
    {
        Calendar calendar = Calendar.getInstance();
        calendar.add(Calendar.DATE, -elapsedDays);
        return calendar.getTime();
    }

    private void clean(boolean skipActivityStream, CleaningExecutor executor) throws AntiSpamException
    {
        // Make sure we don't generate Activity Stream events since we don't want spam cleaning to end up in the
        // Activity as it would swamp all other activities and hide it under its volume.
        if (skipActivityStream) {
            this.observationManager.notify(new AntiSpamBeginFoldEvent(), null, null);
        }
        try {
            executor.clean();
        } finally {
            if (skipActivityStream) {
                this.observationManager.notify(new AntiSpamEndFoldEvent(), null, null);
            }
        }
    }

    private void deleteRevisions(Collection<DocumentReference> authorReferences, XWikiDocument document, XWiki xwiki,
        XWikiContext xcontext) throws Exception
    {
        // Start with the oldest revision (for performance reason as we don't have to make the last revision's content
        // be the current document's content at each delete).
        Version[] versions = document.getRevisions(xcontext);

        // A document can have 0 revisions (if they've all been deleted)
        if (versions.length == 0) {
            return;
        }

        for (int i = 0; i < versions.length; i++) {
            // Get the revision author
            String revision = versions[i].toString();
            XWikiRCSNodeInfo revisionInfo = document.getRevisionInfo(revision, xcontext);
            DocumentReference revisionAuthor = this.userDocumentReferenceResolver.resolve(revisionInfo.getAuthor());
            if (authorReferences.contains(revisionAuthor)) {
                deleteRevision(versions[i], document, xwiki, xcontext);
            }
        }
    }

    /**
     * This method should be provided by XWiki's platform, see http://jira.xwiki.org/browse/XWIKI-13036
     * The code below has been copied from DeleteVersionsAction.
     */
    private void deleteRevision(Version version, XWikiDocument document, XWiki xwiki, XWikiContext xcontext)
        throws Exception
    {
        XWikiDocumentArchive documentArchive = document.getDocumentArchive();
        documentArchive.removeVersions(version, version, xcontext);
        xwiki.getVersioningStore().saveXWikiDocArchive(documentArchive, true, xcontext);
        document.setDocumentArchive(documentArchive);

        // Is this the last remaining version? If so, then recycle the document.
        if (documentArchive.getLatestVersion() == null) {
            xwiki.deleteAllDocuments(document, false, xcontext);
        } else {
            // There are still some versions left.
            // If we delete the most recent (current) version, then rollback to latest undeleted version.
            if (!document.getRCSVersion().equals(documentArchive.getLatestVersion())) {
                XWikiDocument newdoc = documentArchive.loadDocument(documentArchive.getLatestVersion(), xcontext);
                // Reset the document reference, since the one taken from the archive might be wrong (old name from
                // before a rename)
                newdoc.setDocumentReference(document.getDocumentReference());
                // Make sure we don't create a new rev!
                newdoc.setMetaDataDirty(false);
                newdoc.addXObjectsToRemoveFromVersion(document);
                // Note: make sure we have events sent so that the SOLR module (for example) can reindex the document's
                // content.
                xwiki.saveDocument(newdoc, xcontext);
            }
        }
    }

    private boolean hasSeveralRevisions(XWikiDocument document, XWiki xwiki, XWikiContext xcontext)
        throws Exception
    {
        XWikiCriteriaService criteriaService = xwiki.getCriteriaService(xcontext);
        RevisionCriteria revisionCriteria = criteriaService.getRevisionCriteriaFactory().createRevisionCriteria(
            PeriodFactory.createMaximumPeriod(), true);
        revisionCriteria.setRange(RangeFactory.createTailRange(2));
        return document.getRevisions(revisionCriteria, xcontext).size() > 1;
    }

    private DocumentReference resolveSolrDocument(SolrDocument solrDocument, ComponentManager componentManager)
        throws ComponentLookupException
    {
        DocumentReference resultDocumentReference;

        // Starting with 7.2+ (Nested Spaces) SolrDocument will contain an escaped list of spaces,
        // whereas post 7.2 it contains an unescaped space name.
        // Starting with 7.2+ there's a Solr Document Reference Resolver available which should be used.
        Type solrResolverType = new DefaultParameterizedType(null, DocumentReferenceResolver.class, SolrDocument.class);
        if (componentManager.hasComponent(solrResolverType)) {
            DocumentReferenceResolver<SolrDocument> solrResolver = componentManager.getInstance(solrResolverType);
            resultDocumentReference = solrResolver.resolve(solrDocument);
        } else {
            resultDocumentReference = new DocumentReference((String) solrDocument.get(FieldUtils.WIKI),
                (String) solrDocument.get(FieldUtils.SPACE), (String) solrDocument.get(FieldUtils.NAME));
        }
        return resultDocumentReference;
    }

    private void waitForSolrIndexing() throws Exception
    {
        // Important: Make sure the Solr indexing queue is empty since otherwise a document could be in the indexing
        // queue. For example after some of the antispam tool removed its last revision which was containing some
        // spam and the search would wrongly match that document and return it!
        while (this.solrIndexer.getQueueSize() > 0) {
            Thread.sleep(100L);
        }
    }

    private interface CleaningExecutor
    {
        void clean() throws AntiSpamException;
    }
}
