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
import java.util.LinkedHashMap;
import java.util.Map;

import org.xwiki.model.reference.DocumentReference;
import org.xwiki.stability.Unstable;

/**
 * A page matching spam keywords, found when searching for spam.
 *
 * @version $Id$
 * @since 1.14.0
 */
@Unstable
public class KeywordMatch
{
    private final DocumentReference documentReference;

    private final DocumentReference authorReference;

    private final Map<String, String> matchedContent;

    /**
     * @param documentReference the reference to the page matching the keywords
     * @param authorReference the reference to the last author of the page, {@code null} for the guest user
     * @param matchedContent the text matching each keyword, with the text around it
     */
    public KeywordMatch(DocumentReference documentReference, DocumentReference authorReference,
        Map<String, String> matchedContent)
    {
        this.documentReference = documentReference;
        this.authorReference = authorReference;
        this.matchedContent = new LinkedHashMap<>(matchedContent);
    }

    /**
     * @return the reference to the page matching the keywords
     */
    public DocumentReference getDocumentReference()
    {
        return this.documentReference;
    }

    /**
     * @return the reference to the last author of the page, {@code null} for the guest user
     */
    public DocumentReference getAuthorReference()
    {
        return this.authorReference;
    }

    /**
     * @return the text matching each keyword, with the text around it (see {@link SpamLogEntry#getMatchedContent()})
     */
    public Map<String, String> getMatchedContent()
    {
        return Collections.unmodifiableMap(this.matchedContent);
    }
}
