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

import java.net.URL;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import javax.inject.Provider;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.contrib.antispam.UserTrustManager;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.EntityReference;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;
import org.xwiki.wiki.descriptor.WikiDescriptor;
import org.xwiki.wiki.descriptor.WikiDescriptorManager;

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link DefaultProfileLinkChecker}.
 *
 * @version $Id$
 */
@ComponentTest
class DefaultProfileLinkCheckerTest
{
    private static final DocumentReference USER_REFERENCE = new DocumentReference("xwiki", "XWiki", "Spammer");

    @InjectMockComponents
    private DefaultProfileLinkChecker checker;

    @MockComponent
    private SpamCheckerModel model;

    @MockComponent
    private UserTrustManager userTrustManager;

    @MockComponent
    private WikiDescriptorManager wikiDescriptorManager;

    @MockComponent
    private Provider<XWikiContext> contextProvider;

    private XWikiContext xcontext;

    private XWikiDocument profile;

    private BaseObject userObject;

    private BaseObject commentObject;

    @BeforeEach
    void setUp()
    {
        when(this.model.isProfileLinkCheckActive()).thenReturn(true);
        when(this.model.getAllowedDomains()).thenReturn(Arrays.asList("github.com", " XWiki.org "));
        this.xcontext = mock(XWikiContext.class);
        when(this.contextProvider.get()).thenReturn(this.xcontext);

        this.userObject = new BaseObject();
        this.commentObject = new BaseObject();
        this.profile = mock(XWikiDocument.class);
        when(this.profile.getDocumentReference()).thenReturn(USER_REFERENCE);
        when(this.profile.getTitle()).thenReturn("");
        when(this.profile.getContent()).thenReturn("{{include reference=\"XWiki.XWikiUserSheet\"/}}");
        when(this.profile.getXObject(isXClass("XWikiUsers"))).thenReturn(this.userObject);
        when(this.profile.getXObjects(isXClass("XWikiUsers"))).thenReturn(Collections.singletonList(this.userObject));
        // A removed xobject leaves a hole in the list.
        when(this.profile.getXObjects(isXClass("XWikiComments"))).thenReturn(Arrays.asList(null, this.commentObject));
    }

    private static EntityReference isXClass(String name)
    {
        return argThat(reference -> reference != null && name.equals(reference.getName()));
    }

    @Test
    void getForbiddenLinksInProfileOfUntrustedUser() throws Exception
    {
        this.userObject.setLargeStringValue("comment", "[[CNC machining>>http://www.kzd-cncmachining.com/]] best "
            + "price, see http://www.kzd-cncmachining.com/");
        this.userObject.setStringValue("blog", "https://bqplate.in");
        when(this.profile.getContent()).thenReturn("[[bet>>url:https://www.Bet953.com/en/]] casino");
        this.commentObject.setLargeStringValue("comment", "Visit ftp://files.example.org/promo|now");

        List<String> links = this.checker.getForbiddenLinks(this.profile, null, USER_REFERENCE);

        // Each link is reported once even when present several times.
        assertEquals(Arrays.asList("https://www.Bet953.com/en/", "http://www.kzd-cncmachining.com/",
            "https://bqplate.in", "ftp://files.example.org/promo"), links);
    }

    @Test
    void getForbiddenLinksIgnoresAllowedDomainsAndTheirSubdomains() throws Exception
    {
        this.userObject.setLargeStringValue("comment",
            "See https://github.com/someone, https://www.xwiki.org/xwiki/bin/view/Main/ and https://GitHub.com.");

        assertTrue(this.checker.getForbiddenLinks(this.profile, null, USER_REFERENCE).isEmpty());
    }

    @Test
    void getForbiddenLinksWhenAllowedDomainIsOnlyTheUserInfoOrASuffix() throws Exception
    {
        this.userObject.setLargeStringValue("comment",
            "https://github.com@evil.example/ and https://notgithub.com/ and https://github.com.evil.example:8080/");

        assertEquals(Arrays.asList("https://github.com@evil.example/", "https://notgithub.com/",
            "https://github.com.evil.example:8080/"), this.checker.getForbiddenLinks(this.profile, null, USER_REFERENCE));
    }

    @Test
    void getForbiddenLinksIgnoresTheLinksToTheWikiItself() throws Exception
    {
        when(this.xcontext.getURL()).thenReturn(new URL("http://localhost:8080/xwiki/bin/view/XWiki/Spammer"));
        WikiDescriptor mainWiki = new WikiDescriptor("xwiki", "xwiki");
        WikiDescriptor subwiki = new WikiDescriptor("sub", "sub.example.org");
        subwiki.addAlias("Other.Example.net");
        when(this.wikiDescriptorManager.getAll()).thenReturn(Arrays.asList(mainWiki, subwiki));
        this.userObject.setLargeStringValue("comment", "See http://localhost:8080/xwiki/bin/view/Main/, "
            + "https://sub.example.org/xwiki/, https://www.other.example.net/ and https://evil.xwiki/");

        // The alias "xwiki" of the main wiki isn't a domain, so it doesn't allow its "subdomains".
        assertEquals(Arrays.asList("https://evil.xwiki/"),
            this.checker.getForbiddenLinks(this.profile, null, USER_REFERENCE));
    }

    @Test
    void getForbiddenLinksIgnoresTheLinksAlreadyInThePreviousVersion() throws Exception
    {
        // E.g. an admin added a link to the profile, and the user then saves their profile.
        XWikiDocument previousProfile = mock(XWikiDocument.class);
        when(previousProfile.getTitle()).thenReturn("");
        when(previousProfile.getContent()).thenReturn("Works at https://company.example/");
        when(previousProfile.getXObjects(any())).thenReturn(Collections.emptyList());
        this.userObject.setLargeStringValue("comment", "https://company.example/");

        assertTrue(this.checker.getForbiddenLinks(this.profile, previousProfile, USER_REFERENCE).isEmpty());
        verify(this.userTrustManager, never()).isTrustedUser(any(), any());

        this.userObject.setLargeStringValue("comment", "https://company.example/ and https://spam.example/");
        assertEquals(Arrays.asList("https://spam.example/"),
            this.checker.getForbiddenLinks(this.profile, previousProfile, USER_REFERENCE));
    }

    @Test
    void getForbiddenLinksWhenUserIsTrusted() throws Exception
    {
        this.userObject.setLargeStringValue("comment", "My site: https://example.org");
        when(this.userTrustManager.isTrustedUser(USER_REFERENCE, USER_REFERENCE)).thenReturn(true);

        assertTrue(this.checker.getForbiddenLinks(this.profile, null, USER_REFERENCE).isEmpty());
    }

    @Test
    void getForbiddenLinksWhenNoLinkDoesNotCheckTrust() throws Exception
    {
        this.userObject.setLargeStringValue("comment", "I write documentation, mail me at someone@example.org");

        assertTrue(this.checker.getForbiddenLinks(this.profile, null, USER_REFERENCE).isEmpty());
        verify(this.userTrustManager, never()).isTrustedUser(any(), any());
    }

    @Test
    void getForbiddenLinksWhenNotAProfile() throws Exception
    {
        XWikiDocument document = mock(XWikiDocument.class);
        when(document.getContent()).thenReturn("https://example.org");

        assertTrue(this.checker.getForbiddenLinks(document, null, USER_REFERENCE).isEmpty());
        verify(this.userTrustManager, never()).isTrustedUser(any(), any());
    }

    @Test
    void getForbiddenLinksWhenCheckIsNotActive() throws Exception
    {
        this.userObject.setLargeStringValue("comment", "https://example.org");
        when(this.model.isProfileLinkCheckActive()).thenReturn(false);

        assertTrue(this.checker.getForbiddenLinks(this.profile, null, USER_REFERENCE).isEmpty());
    }
}
