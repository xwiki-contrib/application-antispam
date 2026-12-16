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
import java.util.Collection;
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

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.doc.XWikiAttachment;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;
import com.xpn.xwiki.objects.BaseProperty;
import com.xpn.xwiki.objects.classes.BaseClass;
import com.xpn.xwiki.objects.classes.PasswordClass;
import com.xpn.xwiki.objects.classes.PropertyClass;
import com.xpn.xwiki.objects.classes.StaticListClass;

/**
 * Default implementation of {@link DocumentSpamDetector}.
 *
 * @version $Id$
 * @since 1.14.0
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
     * Separates the texts written by users in the content checked: the paragraph separator, which the texts don't
     * contain (it's removed from them). It's a line terminator, which neither {@code .} nor {@code \s} match, and not a
     * word character: a keyword can't match the end of a text and the start of the next one, and the text displayed
     * around a match can be cut to the text containing it.
     */
    private static final char TEXT_SEPARATOR = '\u2029';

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

    @Inject
    private DocumentChangeHistory history;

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
        // When saving, only the spam that the save adds is the author's doing: the spam that was already there (e.g.
        // saved before a matching keyword was added) is not.
        Check check = check(document, source == SpamLogEntry.Source.SAVE ? document.getOriginalDocument() : null,
            authorReference, ip);
        SpamLogEntry entry = null;
        if (check.result().isSpam()) {
            entry = new SpamLogEntry(authorReference, document.getDocumentReference(), check.reason(), source)
                .setMatchedContent(check.result().getMatchedContent()).setIP(ip);
            // A scan checks the whole page, whose spam may have been added by an earlier change than the last one, as
            // when a legitimate user changes a page holding spam saved before a matching keyword was added: check
            // the last change alone, as when saving, so that its author isn't taken for the author of the spam. The
            // history is only loaded for the pages holding spam.
            if (source == SpamLogEntry.Source.SCAN) {
                XWikiDocument previousDocument = this.history.getVersionBeforeLastChange(document);
                entry.setAddedEarlier(previousDocument != null
                    && !check(document, previousDocument, authorReference, ip).result().isSpam());
            }
        }
        return entry;
    }

    /**
     * The spam found in a page, and why it's spam.
     *
     * @param result the result of the check
     * @param reason why the content is spam, when it is
     */
    private record Check(SpamCheckerResult result, SpamLogEntry.Reason reason)
    {
    }

    /**
     * @param document the page to check
     * @param previousDocument the page before the change to check, {@code null} to check the whole page
     * @param authorReference the author of the change
     * @param ip the IP address of the author, {@code null} if unknown
     * @return the spam found, by the keywords and spammer IP addresses first, then by the profile links
     */
    private Check check(XWikiDocument document, XWikiDocument previousDocument, DocumentReference authorReference,
        String ip) throws AntiSpamException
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
        if (previousDocument != null && !previousDocument.isNew()) {
            parameters.put("previousContent", getUserText(previousDocument));
        }

        SpamCheckerResult result = this.checker.isSpam(new StringReader(getUserText(document)), parameters);
        result = new SpamCheckerResult(result.isSpam(), toText(result.getMatchedContent()));
        if (result.isSpam()) {
            return new Check(result, result.getMatchedContent().isEmpty() ? SpamLogEntry.Reason.IP_ADDRESS
                : SpamLogEntry.Reason.KEYWORDS);
        }
        return new Check(checkProfileLinks(document, previousDocument, authorReference),
            SpamLogEntry.Reason.PROFILE_LINKS);
    }

    @Override
    public Map<String, String> matchKeywords(XWikiDocument document, List<String> keywords) throws AntiSpamException
    {
        Map<String, Object> parameters = new HashMap<>();
        parameters.put(DOCUMENT_PARAMETER, document.getDocumentReference());
        parameters.put("keywords", keywords);
        return toText(this.checker.isSpam(new StringReader(getUserText(document)), parameters).getMatchedContent());
    }

    /**
     * @param document the document to check
     * @return the texts that users write in the document, separated by {@link #TEXT_SEPARATOR}: the names of its page
     *         and spaces, its title, its content, its version summary, the names and comments of its attachments,
     *         the labels, hints and static list values of the properties of its xclass, and the values of the text and
     *         list properties of its xobjects (e.g. its comments and its tags), passwords excepted. The rest of the
     *         document, such as its metadata or the names and types of the properties of its xclass, is not written by
     *         users and would match keywords that are also technical words.
     */
    private String getUserText(XWikiDocument document)
    {
        StringBuilder text = new StringBuilder();
        for (EntityReference reference = document.getDocumentReference();
            reference != null && reference.getType() != EntityType.WIKI; reference = reference.getParent()) {
            appendText(text, reference.getName());
        }
        appendText(text, document.getTitle());
        appendText(text, document.getContent());
        appendText(text, document.getComment());
        for (XWikiAttachment attachment : document.getAttachmentList()) {
            appendText(text, attachment.getFilename());
            appendText(text, attachment.getComment());
        }
        for (Object field : document.getXClass().getFieldList()) {
            PropertyClass propertyClass = (PropertyClass) field;
            appendText(text, propertyClass.getPrettyName());
            // The hint as written, not its translation.
            appendText(text, propertyClass.getLargeStringValue("hint"));
            if (propertyClass instanceof StaticListClass staticListClass) {
                appendText(text, staticListClass.getValues());
            }
        }
        XWikiContext xcontext = this.contextProvider.get();
        for (List<BaseObject> xobjects : document.getXObjects().values()) {
            for (BaseObject xobject : xobjects) {
                // The list of xobjects can have holes, for the xobjects that have been removed.
                if (xobject != null) {
                    appendPropertyValues(text, xobject, xcontext);
                }
            }
        }
        return text.toString();
    }

    private void appendPropertyValues(StringBuilder text, BaseObject xobject, XWikiContext xcontext)
    {
        BaseClass xclass = xobject.getXClass(xcontext);
        for (Object field : xobject.getFieldList()) {
            BaseProperty<?> property = (BaseProperty<?>) field;
            if (xclass == null || !(xclass.get(property.getName()) instanceof PasswordClass)) {
                Object value = property.getValue();
                if (value instanceof String string) {
                    appendText(text, string);
                } else if (value instanceof Collection<?> values) {
                    values.forEach(item -> appendText(text, String.valueOf(item)));
                }
            }
        }
    }

    private void appendText(StringBuilder text, String value)
    {
        if (StringUtils.isNotEmpty(value)) {
            text.append(StringUtils.remove(value, TEXT_SEPARATOR)).append(TEXT_SEPARATOR);
        }
    }

    /**
     * Display the text around the matched keywords without the other texts of the document around it, e.g. the end of
     * the title before the content.
     */
    private Map<String, String> toText(Map<String, String> matchedContent)
    {
        Map<String, String> text = new LinkedHashMap<>();
        for (Map.Entry<String, String> match : matchedContent.entrySet()) {
            String excerpt = getMatchedText(match.getKey(), match.getValue());
            text.put(match.getKey().replace(TEXT_SEPARATOR, ' '), WHITESPACES.matcher(excerpt).replaceAll(" ").trim());
        }
        return text;
    }

    /**
     * @param matchedText the text matching a keyword
     * @param excerpt the content checked around the matched text, cut anywhere
     * @return the last text containing the matched text (the excerpt is taken around the last match), without the
     *         texts around it, or the whole excerpt when the matched text spans several texts
     */
    private String getMatchedText(String matchedText, String excerpt)
    {
        String[] texts = StringUtils.split(excerpt, TEXT_SEPARATOR);
        for (int i = texts.length - 1; i >= 0; i--) {
            if (texts[i].contains(matchedText)) {
                return texts[i];
            }
        }
        return excerpt.replace(TEXT_SEPARATOR, ' ');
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
