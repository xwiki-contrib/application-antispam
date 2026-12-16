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
package org.xwiki.contrib.antispam;

import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;

import org.xwiki.model.reference.DocumentReference;
import org.xwiki.stability.Unstable;

/**
 * An entry of the spam log: spam found when a page was saved or when pages were scanned.
 *
 * @version $Id$
 * @since 1.14.0
 */
@Unstable
public class SpamLogEntry
{
    /**
     * Why the content was considered as spam.
     */
    public enum Reason
    {
        /**
         * The content matches spam keywords.
         */
        KEYWORDS,

        /**
         * The content was saved from the IP address of a known spammer.
         */
        IP_ADDRESS,

        /**
         * An untrusted user added external links to a user profile.
         */
        PROFILE_LINKS,

        /**
         * An administrator chose to delete the author, e.g. after looking at their changes.
         */
        ADMINISTRATOR
    }

    /**
     * When the spam was found.
     */
    public enum Source
    {
        /**
         * When saving the page: the save has been cancelled.
         */
        SAVE,

        /**
         * When scanning existing pages: the spam is still in the page.
         */
        SCAN,

        /**
         * When an administrator searched for spam and deleted its author, with their changes.
         */
        MANUAL
    }

    /**
     * Where the handling of the spam stands.
     */
    public enum Status
    {
        /**
         * The spam is still in the page and its author hasn't been disabled (because they're protected): someone has
         * to review the page.
         */
        TO_REVIEW,

        /**
         * The spam has been handled automatically: the save has been cancelled or the author has been disabled.
         */
        HANDLED,

        /**
         * Someone has reviewed the entry and confirmed that it's spam, which they've handled.
         */
        SPAM,

        /**
         * Someone has reviewed the entry and found that it's not spam.
         */
        NOT_SPAM
    }

    private final Date date;

    private final DocumentReference authorReference;

    private final DocumentReference documentReference;

    private final Reason reason;

    private final Source source;

    private Map<String, String> matchedContent = Collections.emptyMap();

    private String ip;

    private boolean userDisabled;

    private boolean addedEarlier;

    private Status status;

    private DocumentReference reviewerReference;

    /**
     * @param authorReference the reference to the author of the spam, {@code null} for the guest user
     * @param documentReference the reference to the page containing the spam
     * @param reason why the content was considered as spam
     * @param source when the spam was found
     */
    public SpamLogEntry(DocumentReference authorReference, DocumentReference documentReference, Reason reason,
        Source source)
    {
        this(new Date(), authorReference, documentReference, reason, source);
    }

    /**
     * @param date when the spam was found
     * @param authorReference the reference to the author of the spam, {@code null} for the guest user
     * @param documentReference the reference to the page containing the spam
     * @param reason why the content was considered as spam
     * @param source when the spam was found
     */
    public SpamLogEntry(Date date, DocumentReference authorReference, DocumentReference documentReference,
        Reason reason, Source source)
    {
        this.date = date;
        this.authorReference = authorReference;
        this.documentReference = documentReference;
        this.reason = reason;
        this.source = source;
    }

    /**
     * @return when the spam was found
     */
    public Date getDate()
    {
        return this.date;
    }

    /**
     * @return the reference to the author of the spam, {@code null} for the guest user
     */
    public DocumentReference getAuthorReference()
    {
        return this.authorReference;
    }

    /**
     * @return the reference to the page containing the spam
     */
    public DocumentReference getDocumentReference()
    {
        return this.documentReference;
    }

    /**
     * @return why the content was considered as spam
     */
    public Reason getReason()
    {
        return this.reason;
    }

    /**
     * @return when the spam was found
     */
    public Source getSource()
    {
        return this.source;
    }

    /**
     * @return the text that matched (e.g. a keyword or a link), associated with the content around it
     */
    public Map<String, String> getMatchedContent()
    {
        return this.matchedContent;
    }

    /**
     * @param matchedContent the text that matched (e.g. a keyword or a link), associated with the content around it
     * @return this entry
     */
    public SpamLogEntry setMatchedContent(Map<String, String> matchedContent)
    {
        this.matchedContent = new LinkedHashMap<>(matchedContent);
        return this;
    }

    /**
     * @return the IP address from which the spam was saved, {@code null} when unknown (e.g. when found by a scan)
     */
    public String getIP()
    {
        return this.ip;
    }

    /**
     * @param ip the IP address from which the spam was saved
     * @return this entry
     */
    public SpamLogEntry setIP(String ip)
    {
        this.ip = ip;
        return this;
    }

    /**
     * @return {@code true} if someone has to review the page (see {@link Status#TO_REVIEW})
     */
    public boolean isToReview()
    {
        return getStatus() == Status.TO_REVIEW;
    }

    /**
     * @return where the handling of the spam stands: the status set, or when none is set, {@link Status#TO_REVIEW}
     *         for spam found by a scan whose author hasn't been disabled and {@link Status#HANDLED} otherwise
     */
    public Status getStatus()
    {
        if (this.status != null) {
            return this.status;
        }
        return this.source == Source.SCAN && !this.userDisabled ? Status.TO_REVIEW : Status.HANDLED;
    }

    /**
     * @param status where the handling of the spam stands, {@code null} to compute it from the source and from
     *            whether the author has been disabled
     * @return this entry
     */
    public SpamLogEntry setStatus(Status status)
    {
        this.status = status;
        return this;
    }

    /**
     * @return {@code true} if the author has been disabled, {@code false} if they are protected (or the guest user),
     *         or if the spam was added by an earlier change than theirs (see {@link #isAddedEarlier()})
     */
    public boolean isUserDisabled()
    {
        return this.userDisabled;
    }

    /**
     * @param userDisabled {@code true} if the author has been disabled
     * @return this entry
     */
    public SpamLogEntry setUserDisabled(boolean userDisabled)
    {
        this.userDisabled = userDisabled;
        return this;
    }

    /**
     * A scan checks the whole page, whose spam may have been added by an earlier change than the last one: the author
     * of the entry, who made the last change, may then not be the author of the spam.
     *
     * @return {@code true} if the spam found by a scan was already in the page before the change of the author of the
     *         entry, {@code false} if their change added it
     * @since 1.15.0
     */
    @Unstable
    public boolean isAddedEarlier()
    {
        return this.addedEarlier;
    }

    /**
     * @param addedEarlier {@code true} if the spam was already in the page before the change of the author of the
     *            entry
     * @return this entry
     * @since 1.15.0
     */
    @Unstable
    public SpamLogEntry setAddedEarlier(boolean addedEarlier)
    {
        this.addedEarlier = addedEarlier;
        return this;
    }

    /**
     * @return the reference to the user who reviewed the spam, {@code null} if nobody has
     */
    public DocumentReference getReviewerReference()
    {
        return this.reviewerReference;
    }

    /**
     * @param reviewerReference the reference to the user who reviewed the spam, e.g. the administrator who deleted its
     *            author
     * @return this entry
     */
    public SpamLogEntry setReviewerReference(DocumentReference reviewerReference)
    {
        this.reviewerReference = reviewerReference;
        return this;
    }
}
