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
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import javax.inject.Inject;
import javax.inject.Named;
import javax.inject.Provider;
import javax.inject.Singleton;

import org.apache.commons.lang3.StringUtils;
import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.contrib.antispam.SpamChecker;
import org.xwiki.contrib.antispam.SpamCheckerResult;
import org.xwiki.contrib.antispam.SpamLogEntry;
import org.xwiki.model.EntityType;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.EntityReference;
import org.xwiki.model.reference.EntityReferenceSerializer;
import org.xwiki.xml.XMLUtils;

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.XWikiException;
import com.xpn.xwiki.doc.XWikiDocument;

/**
 * Default implementation of {@link DocumentSpamDetector}.
 *
 * @version $Id$
 * @since 1.14
 */
@Component
@Singleton
public class DefaultDocumentSpamDetector implements DocumentSpamDetector
{
    private static final String ANTISPAM_SPACE = "AntiSpam";

    private static final String CODE_SPACE = "Code";

    /**
     * The spaces holding the application's own pages, as lists of space names starting with the top-level one.
     */
    private static final Set<List<String>> APPLICATION_SPACES = Set.of(List.of(ANTISPAM_SPACE),
        List.of(ANTISPAM_SPACE, CODE_SPACE), List.of(ANTISPAM_SPACE, CODE_SPACE, "SpamLog"));

    private static final String DOCUMENT_PARAMETER = "documentReference";

    private static final char WILDCARD = '*';

    /**
     * An XML tag, or the part of a tag cut at the start or at the end of an excerpt of the XML serialization.
     */
    private static final Pattern XML_TAG = Pattern.compile("<[^<>]*>|^/?[\\w:.-]*>|<[^>]*$");

    private static final Pattern WHITESPACES = Pattern.compile("\\s+");

    private static final String PROFILE_LINK_CONTEXT = "link added to a user profile by an untrusted user";

    @Inject
    @Named("simple")
    private SpamChecker checker;

    @Inject
    private SpamCheckerModel model;

    @Inject
    private ProfileLinkChecker profileLinkChecker;

    @Inject
    private EntityReferenceSerializer<String> entityReferenceSerializer;

    @Inject
    private Provider<XWikiContext> contextProvider;

    @Override
    public boolean isChecked(DocumentReference documentReference)
    {
        return !isInAntiSpamSpace(documentReference) && !isExcluded(documentReference);
    }

    private boolean isExcluded(DocumentReference documentReference)
    {
        String spaceReference = this.entityReferenceSerializer.serialize(documentReference.getParent());
        String pageReference = this.entityReferenceSerializer.serialize(documentReference);
        for (String exclude : this.model.getExcludes()) {
            if (exclude.indexOf(WILDCARD) < 0 ? exclude.equals(spaceReference) || exclude.equals(pageReference)
                : toPattern(exclude).matcher(pageReference).matches()) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param exclude an exclude containing wildcards, e.g. {@code xwiki:Blog.*}
     * @return the regular expression matching the full page references matched by the exclude: a wildcard matches any
     *         text in which the escaped characters (e.g. the {@code \:} of a page named {@code a:Sandbox}) are kept
     *         whole, so that the separators it's followed by in the exclude can only match real separators
     */
    private Pattern toPattern(String exclude)
    {
        StringBuilder regex = new StringBuilder();
        for (String part : StringUtils.splitPreserveAllTokens(exclude, WILDCARD)) {
            if (!regex.isEmpty()) {
                regex.append("(?:[^\\\\]|\\\\.)*");
            }
            regex.append(Pattern.quote(part));
        }
        return Pattern.compile(regex.toString());
    }

    @Override
    public SpamLogEntry detect(XWikiDocument document, DocumentReference authorReference, String ip,
        SpamLogEntry.Source source) throws AntiSpamException
    {
        Map<String, Object> parameters = new HashMap<>();
        // Add the IP to the parameters so that content created by known spammer IP can always be considered as spam
        if (ip != null) {
            parameters.put("ip", ip);
        }
        // The author is needed to decide whether the IP address of a spammer is enough to consider content as spam, and
        // the document is used in the messages logged.
        parameters.put("authorReference", authorReference);
        parameters.put(DOCUMENT_PARAMETER, document.getDocumentReference());
        // When saving, only the spam keywords that the save adds are the author's doing: the spam that was already
        // there (e.g. saved before a matching keyword was added) is not.
        XWikiDocument previousDocument = document.getOriginalDocument();
        if (source == SpamLogEntry.Source.SAVE && previousDocument != null && !previousDocument.isNew()) {
            parameters.put("previousContent", toXML(previousDocument));
        }

        // Note: we serialize the document to XML to have its full content including xobjects, xclass definition,
        // title, name, etc.
        SpamCheckerResult result = this.checker.isSpam(new StringReader(toXML(document)), parameters);
        result = new SpamCheckerResult(result.isSpam(), toText(result.getMatchedContent()));
        SpamLogEntry.Reason reason;
        if (result.isSpam()) {
            reason = result.getMatchedContent().isEmpty() ? SpamLogEntry.Reason.IP_ADDRESS
                : SpamLogEntry.Reason.KEYWORDS;
        } else {
            // When saving, only the links that the save adds are the author's doing.
            result = checkProfileLinks(document,
                source == SpamLogEntry.Source.SAVE ? document.getOriginalDocument() : null, authorReference);
            reason = SpamLogEntry.Reason.PROFILE_LINKS;
        }
        SpamLogEntry entry = null;
        if (result.isSpam()) {
            entry = new SpamLogEntry(authorReference, document.getDocumentReference(), reason, source)
                .setMatchedContent(result.getMatchedContent()).setIP(ip);
        }
        return entry;
    }

    @Override
    public Map<String, String> matchKeywords(XWikiDocument document, List<String> keywords) throws AntiSpamException
    {
        Map<String, Object> parameters = new HashMap<>();
        parameters.put(DOCUMENT_PARAMETER, document.getDocumentReference());
        parameters.put("keywords", keywords);
        return toText(this.checker.isSpam(new StringReader(toXML(document)), parameters).getMatchedContent());
    }

    /**
     * The content checked is the XML serialization of the document: display the text around the matched keywords as
     * the user wrote it, without the XML tags and entities of the serialization.
     */
    private Map<String, String> toText(Map<String, String> matchedContent)
    {
        Map<String, String> text = new LinkedHashMap<>();
        for (Map.Entry<String, String> match : matchedContent.entrySet()) {
            String excerpt = getMatchedElementText(match.getKey(), match.getValue());
            excerpt = XMLUtils.unescape(excerpt);
            text.put(match.getKey(), WHITESPACES.matcher(excerpt).replaceAll(" ").trim());
        }
        return text;
    }

    /**
     * @param matchedText the text matching a keyword, as found in the XML serialization
     * @param excerpt the XML serialization around the matched text, cut anywhere
     * @return the text of the XML element containing the matched text, without the values of the elements around it
     *         (e.g. the {@code false} of the {@code <hidden>} element preceding the {@code <content>} element), or the
     *         whole excerpt without its tags when the matched text spans several elements
     */
    private String getMatchedElementText(String matchedText, String excerpt)
    {
        // Split on the complete tags and the parts of tags cut at the edges of the excerpt. The text of the document
        // never contains a raw '<', which is escaped.
        for (String elementText : XML_TAG.split(excerpt)) {
            if (elementText.contains(matchedText)) {
                return elementText;
            }
        }
        return XML_TAG.matcher(excerpt).replaceAll(" ");
    }

    private String toXML(XWikiDocument document) throws AntiSpamException
    {
        try {
            return document.toXML(true, false, false, false, this.contextProvider.get());
        } catch (XWikiException e) {
            throw new AntiSpamException(String.format("Failed to serialize [%s]", document.getDocumentReference()),
                e);
        }
    }

    /**
     * Consider as spam a user profile in which an untrusted user adds links to domains that are not allowed.
     */
    private SpamCheckerResult checkProfileLinks(XWikiDocument document, XWikiDocument previousDocument,
        DocumentReference authorReference) throws AntiSpamException
    {
        List<String> forbiddenLinks =
            this.profileLinkChecker.getForbiddenLinks(document, previousDocument, authorReference);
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
     * @return {@code true} if the document is one of the application's own pages: located directly in its top-level
     *         {@code AntiSpam} space (e.g. {@code AntiSpam.WebHome}), in its {@code AntiSpam.Code} space (e.g.
     *         {@code AntiSpam.Code.Keywords}, whose keywords would match themselves) or in the
     *         {@code AntiSpam.Code.SpamLog} space holding the spam log entries (which contain the spam they log);
     *         {@code false} otherwise (e.g. for {@code Sandbox.AntiSpam.Page} or {@code AntiSpam.Other.Page})
     */
    private boolean isInAntiSpamSpace(DocumentReference documentReference)
    {
        List<String> spaceNames = new ArrayList<>();
        for (EntityReference reference = documentReference.getParent(); reference.getType() == EntityType.SPACE;
            reference = reference.getParent()) {
            spaceNames.add(0, reference.getName());
        }
        return APPLICATION_SPACES.contains(spaceNames);
    }
}
