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

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

import org.jsoup.Jsoup;
import org.jsoup.parser.Parser;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * Tests for the document {@code AntiSpam.Code.Translations}.
 *
 * @version $Id$
 */
class TranslationsTest
{
    /**
     * The longest hint displayed on two lines in the administration section, on a 1366 pixels wide screen.
     */
    private static final int MAX_HINT_LENGTH = 175;

    @Test
    void hintsFitOnTwoLines() throws Exception
    {
        String content;
        try (InputStream stream = getClass().getResourceAsStream("/AntiSpam/Code/Translations.xml")) {
            content = Jsoup.parse(new String(stream.readAllBytes(), StandardCharsets.UTF_8), "", Parser.xmlParser())
                .select("xwikidoc > content").first().wholeText();
        }
        List<String> hints = content.lines()
            .filter(line -> line.contains(".hint=")).map(line -> line.substring(line.indexOf('=') + 1).trim())
            .toList();

        assertFalse(hints.isEmpty());
        assertEquals(List.of(), hints.stream().filter(hint -> hint.length() > MAX_HINT_LENGTH).toList());
    }
}
