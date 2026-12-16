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

import java.io.Reader;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import javax.inject.Named;
import javax.inject.Provider;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.mockito.ArgumentCaptor;
import org.xwiki.bridge.event.DocumentCreatingEvent;
import org.xwiki.bridge.event.DocumentUpdatingEvent;
import org.xwiki.container.Container;
import org.xwiki.container.servlet.HttpServletRequestStub;
import org.xwiki.container.servlet.ServletRequest;
import org.xwiki.contrib.antispam.AntiSpamException;
import org.xwiki.contrib.antispam.SpamLog;
import org.xwiki.contrib.antispam.SpamLogEntry;
import org.xwiki.contrib.antispam.SpamCheckerProtectionManager;
import org.xwiki.contrib.antispam.SpamChecker;
import org.xwiki.contrib.antispam.SpamCheckerResult;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.EntityReferenceSerializer;
import org.xwiki.test.LogLevel;
import org.xwiki.test.annotation.ComponentList;
import org.xwiki.test.junit5.LogCaptureExtension;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.classes.BaseClass;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link SimpleSpamCheckerListener}, with the {@link DefaultDocumentSpamDetector} it uses.
 *
 * @version $Id$
 */
@ComponentTest
@ComponentList(DefaultDocumentSpamDetector.class)
class SimpleSpamCheckerListenerTest
{
    @RegisterExtension
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.WARN);

    @InjectMockComponents
    private SimpleSpamCheckerListener listener;

    @MockComponent
    private SpamCheckerModel model;

    @MockComponent
    @Named("simple")
    private SpamChecker checker;

    @MockComponent
    private SpamCheckerProtectionManager protectionManager;

    @MockComponent
    private Container container;

    @MockComponent
    private ProfileLinkChecker profileLinkChecker;

    @MockComponent
    private SpamLog spamLog;

    @MockComponent
    private Provider<XWikiContext> contextProvider;

    @MockComponent
    private EntityReferenceSerializer<String> serializer;

    /**
     * Used by the detector when scanning, not when saving.
     */
    @MockComponent
    private DocumentChangeHistory history;

    @Test
    void onEventWhenSpamAndAdminUser() throws Exception
    {
        DocumentUpdatingEvent event = new DocumentUpdatingEvent();

        XWikiContext xcontext = mock(XWikiContext.class);
        when(this.contextProvider.get()).thenReturn(xcontext);
        when(xcontext.getUserReference()).thenReturn(new DocumentReference("userwiki", "userspace", "userpage"));

        XWikiDocument document = createDocument(new DocumentReference("wiki", "space", "page"));

        when(this.model.iSpamCheckingActive()).thenReturn(true);
        when(this.model.getExcludes()).thenReturn(Collections.emptyList());

        when(this.checker.isSpam(any(Reader.class), any(Map.class))).thenReturn(new SpamCheckerResult(true));

        // Simulate a protected user.
        when(this.protectionManager.isProtectedUser(any(DocumentReference.class), any(DocumentReference.class)))
            .thenReturn(true);

        this.listener.onEvent(event, document, xcontext);

        // Verify the log message.
        assertEquals(1, logCapture.size());
        assertEquals("User [userwiki:userspace.userpage] tried to save document [wiki:space.page] which contains spam. "
            + "Since that user is protected, it has not been disabled.", logCapture.getMessage(0));
    }

    @Test
    void onEventWhenDocumentInAntiSpamSpace() throws Exception
    {
        DocumentReference documentReference = new DocumentReference("wiki", List.of("AntiSpam", "Code"), "Keywords");
        XWikiContext xcontext = setUpSave();

        this.listener.onEvent(new DocumentUpdatingEvent(), createDocument(documentReference), xcontext);

        verify(this.checker, never()).isSpam(any(Reader.class), any(Map.class));
    }

    @Test
    void onEventWhenDocumentInNestedSpaceNamedAntiSpam() throws Exception
    {
        DocumentReference documentReference =
            new DocumentReference("wiki", Arrays.asList("Sandbox", "AntiSpam"), "Page");
        XWikiContext xcontext = setUpSave();

        this.listener.onEvent(new DocumentUpdatingEvent(), createDocument(documentReference), xcontext);

        verify(this.checker).isSpam(any(Reader.class), any(Map.class));
    }

    @Test
    void onEventWhenDocumentInSpaceNestedUnderAntiSpam() throws Exception
    {
        DocumentReference documentReference =
            new DocumentReference("wiki", Arrays.asList("AntiSpam", "Other"), "Page");
        XWikiContext xcontext = setUpSave();

        this.listener.onEvent(new DocumentUpdatingEvent(), createDocument(documentReference), xcontext);

        verify(this.checker).isSpam(any(Reader.class), any(Map.class));
    }

    @Test
    void onEventWhenDocumentInSpamLogSpace() throws Exception
    {
        DocumentReference documentReference =
            new DocumentReference("wiki", Arrays.asList("AntiSpam", "Code", "SpamLog"), "Entry-20261212-091500-123");
        XWikiContext xcontext = setUpSave();

        this.listener.onEvent(new DocumentUpdatingEvent(), createDocument(documentReference), xcontext);

        verify(this.checker, never()).isSpam(any(Reader.class), any(Map.class));
    }

    @Test
    void onEventWhenDocumentInSpamLogSpaceNotUnderTopLevelAntiSpam() throws Exception
    {
        DocumentReference documentReference =
            new DocumentReference("wiki", Arrays.asList("Sandbox", "AntiSpam", "SpamLog"), "Page");
        XWikiContext xcontext = setUpSave();

        this.listener.onEvent(new DocumentUpdatingEvent(), createDocument(documentReference), xcontext);

        verify(this.checker).isSpam(any(Reader.class), any(Map.class));
    }

    @Test
    void onEventWhenUpdatingComparesWithThePreviousVersion() throws Exception
    {
        DocumentReference documentReference = new DocumentReference("wiki", "Space", "Page");
        XWikiContext xcontext = setUpSave();
        XWikiDocument document = createDocument(documentReference);
        XWikiDocument previousDocument = createDocument(documentReference);
        when(previousDocument.getContent()).thenReturn("previous content");
        when(document.getOriginalDocument()).thenReturn(previousDocument);

        this.listener.onEvent(new DocumentUpdatingEvent(), document, xcontext);

        ArgumentCaptor<Map<String, Object>> parametersCaptor = ArgumentCaptor.forClass(Map.class);
        verify(this.checker).isSpam(any(Reader.class), parametersCaptor.capture());
        // The texts written by users in the previous version: the page and space names, and the content.
        assertEquals("Page\u2029Space\u2029previous content\u2029",
            parametersCaptor.getValue().get("previousContent"));
    }

    @Test
    void onEventWhenCreatingChecksTheWholeContent() throws Exception
    {
        DocumentReference documentReference = new DocumentReference("wiki", "Space", "Page");
        XWikiContext xcontext = setUpSave();
        XWikiDocument document = createDocument(documentReference);
        XWikiDocument previousDocument = createDocument(documentReference);
        when(previousDocument.isNew()).thenReturn(true);
        when(document.getOriginalDocument()).thenReturn(previousDocument);

        this.listener.onEvent(new DocumentCreatingEvent(), document, xcontext);

        ArgumentCaptor<Map<String, Object>> parametersCaptor = ArgumentCaptor.forClass(Map.class);
        verify(this.checker).isSpam(any(Reader.class), parametersCaptor.capture());
        assertFalse(parametersCaptor.getValue().containsKey("previousContent"));
    }

    @Test
    void onEventWhenForbiddenLinksInProfile() throws Exception
    {
        XWikiContext xcontext = setUpSave();
        DocumentReference userReference = new DocumentReference("userwiki", "userspace", "userpage");
        XWikiDocument profile = createDocument(userReference);
        // Only the links that the save adds are the author's: the checker compares with the document before the save.
        XWikiDocument previousProfile = createDocument(userReference);
        when(profile.getOriginalDocument()).thenReturn(previousProfile);
        when(this.profileLinkChecker.getForbiddenLinks(profile, previousProfile, userReference))
            .thenReturn(Arrays.asList("https://bqplate.in/", "https://www.bet953.com/en/"));
        DocumentUpdatingEvent event = new DocumentUpdatingEvent();

        this.listener.onEvent(event, profile, xcontext);

        assertTrue(event.isCanceled());
        // No technical detail nor matching rule for the users who aren't protected.
        assertEquals("Your change looks like spam and hasn't been saved. If this is a mistake, please contact an "
            + "administrator.", event.getReason());
        verify(this.model).disableUser(userReference);
        verify(this.model).logDisabledUser(userReference);
        SpamLogEntry entry = getLogEntry();
        assertEquals(SpamLogEntry.Reason.PROFILE_LINKS, entry.getReason());
        assertEquals(SpamLogEntry.Source.SAVE, entry.getSource());
        assertEquals(userReference, entry.getAuthorReference());
        assertEquals(userReference, entry.getDocumentReference());
        assertTrue(entry.isUserDisabled());
        Map<String, String> expectedMatches = new LinkedHashMap<>();
        expectedMatches.put("https://bqplate.in/", "link added to a user profile by an untrusted user");
        expectedMatches.put("https://www.bet953.com/en/", "link added to a user profile by an untrusted user");
        assertEquals(expectedMatches, entry.getMatchedContent());
    }

    @Test
    void onEventWhenKeywordSpamByProtectedUserIsLogged() throws Exception
    {
        XWikiContext xcontext = setUpSave();
        // The text around the keyword is cut anywhere, with the end and the start of the texts around the one matched.
        Map<String, String> matches = Collections.singletonMap("casino",
            "itle\u2029<b>online casino</b> &\n \"here\"\u2029a tag\u2029Na");
        when(this.checker.isSpam(any(Reader.class), any(Map.class))).thenReturn(new SpamCheckerResult(true, matches));
        when(this.protectionManager.isProtectedUser(any(DocumentReference.class), any(DocumentReference.class)))
            .thenReturn(true);
        DocumentReference documentReference = new DocumentReference("wiki", "space", "page");

        this.listener.onEvent(new DocumentUpdatingEvent(), createDocument(documentReference), xcontext);

        SpamLogEntry entry = getLogEntry();
        assertEquals(SpamLogEntry.Reason.KEYWORDS, entry.getReason());
        assertEquals(documentReference, entry.getDocumentReference());
        // The text is logged as the user wrote it.
        assertEquals(Collections.singletonMap("casino", "<b>online casino</b> & \"here\""),
            entry.getMatchedContent());
        assertFalse(entry.isUserDisabled());
        verify(this.model, never()).disableUser(any());
        assertEquals("User [userwiki:userspace.userpage] tried to save document [wiki:space.page] which contains spam. "
            + "Since that user is protected, it has not been disabled.", this.logCapture.getMessage(0));
    }

    @Test
    void onEventWhenSpamCannotBeLoggedStillCancelsTheSave() throws Exception
    {
        XWikiContext xcontext = setUpSave();
        when(this.checker.isSpam(any(Reader.class), any(Map.class))).thenReturn(new SpamCheckerResult(true));
        doThrow(new AntiSpamException("error")).when(this.spamLog).log(any());
        DocumentUpdatingEvent event = new DocumentUpdatingEvent();

        this.listener.onEvent(event, createDocument(new DocumentReference("wiki", "space", "page")),
            xcontext);

        assertTrue(event.isCanceled());
        assertEquals("Failed to log the spam found in [wiki:space.page]", this.logCapture.getMessage(0));
    }

    private SpamLogEntry getLogEntry() throws Exception
    {
        ArgumentCaptor<SpamLogEntry> entryCaptor = ArgumentCaptor.forClass(SpamLogEntry.class);
        verify(this.spamLog).log(entryCaptor.capture());
        return entryCaptor.getValue();
    }

    @Test
    void onEventWhenNoForbiddenLinks() throws Exception
    {
        XWikiContext xcontext = setUpSave();
        DocumentUpdatingEvent event = new DocumentUpdatingEvent();

        this.listener.onEvent(event, createDocument(new DocumentReference("wiki", "XWiki", "User")),
            xcontext);

        assertFalse(event.isCanceled());
        verify(this.model, never()).disableUser(any());
    }

    @Test
    void onEventWhenKeywordSpamDoesNotCheckLinks() throws Exception
    {
        XWikiContext xcontext = setUpSave();
        when(this.checker.isSpam(any(Reader.class), any(Map.class))).thenReturn(new SpamCheckerResult(true));

        this.listener.onEvent(new DocumentUpdatingEvent(),
            createDocument(new DocumentReference("wiki", "XWiki", "User")), xcontext);

        verify(this.profileLinkChecker, never()).getForbiddenLinks(any(), any(), any());
    }

    private XWikiContext setUpSave() throws Exception
    {
        XWikiContext xcontext = mock(XWikiContext.class);
        when(this.contextProvider.get()).thenReturn(xcontext);
        when(xcontext.getUserReference()).thenReturn(new DocumentReference("userwiki", "userspace", "userpage"));
        when(this.model.iSpamCheckingActive()).thenReturn(true);
        when(this.model.getExcludes()).thenReturn(Collections.emptyList());
        when(this.checker.isSpam(any(Reader.class), any(Map.class))).thenReturn(new SpamCheckerResult(false));
        return xcontext;
    }

    private XWikiDocument createDocument(DocumentReference documentReference)
    {
        XWikiDocument document = mock(XWikiDocument.class);
        when(document.getDocumentReference()).thenReturn(documentReference);
        when(document.getXClass()).thenReturn(new BaseClass());
        return document;
    }

    @Test
    void onEventWhenSpamUsesLastXFFHeaderIPByDefault() throws Exception
    {
        Map<String, Object> parameters = saveSpam("192.0.2.1, 198.51.100.2", -1, "203.0.113.3");

        assertEquals("198.51.100.2", parameters.get("ip"));
        verify(this.model).logSpamAddress("198.51.100.2");
    }

    @Test
    void onEventWhenSpamUsesLastXFFHeaderIPWhenConfiguredPositionIsTooLarge() throws Exception
    {
        Map<String, Object> parameters = saveSpam("192.0.2.1, 198.51.100.2", 5, "203.0.113.3");

        assertEquals("198.51.100.2", parameters.get("ip"));
        verify(this.model).logSpamAddress("198.51.100.2");
    }

    @Test
    void onEventWhenSpamUsesConfiguredXFFHeaderIPPosition() throws Exception
    {
        Map<String, Object> parameters = saveSpam("192.0.2.1, 2001:db8::1, 198.51.100.2", 1, "203.0.113.3");

        assertEquals("2001:db8::1", parameters.get("ip"));
        verify(this.model).logSpamAddress("2001:db8::1");
    }

    @Test
    void onEventWhenSpamAndNoXFFHeader() throws Exception
    {
        Map<String, Object> parameters = saveSpam(null, -1, "203.0.113.3");

        assertEquals("203.0.113.3", parameters.get("ip"));
        verify(this.model).logSpamAddress("203.0.113.3");
    }

    @Test
    void onEventWhenSpamAndXFFHeaderValueIsNotAnIP() throws Exception
    {
        Map<String, Object> parameters = saveSpam("198.51.100.2, {{/code}}{{info}}x{{/info}}", -1, "203.0.113.3");

        assertFalse(parameters.containsKey("ip"));
        verify(this.model, never()).logSpamAddress(any());
    }

    @Test
    void onEventWhenSpamAndXFFHeaderValueIsAnIPWithScope() throws Exception
    {
        Map<String, Object> parameters = saveSpam("fe80::1%]]", -1, "203.0.113.3");

        assertFalse(parameters.containsKey("ip"));
        verify(this.model, never()).logSpamAddress(any());
    }

    @Test
    void onEventWhenSpamAndXFFHeaderValueIsAHostName() throws Exception
    {
        Map<String, Object> parameters = saveSpam("example.org", -1, "203.0.113.3");

        assertFalse(parameters.containsKey("ip"));
        verify(this.model, never()).logSpamAddress(any());
    }

    @Test
    void onEventWhenSpamAndRequestStub() throws Exception
    {
        // The threads that don't handle an HTTP request (e.g. a job copying a page) have a request stub.
        HttpServletRequestStub requestStub = new HttpServletRequestStub.Builder()
            .setHeaders(Map.of("X-Forwarded-For", List.of("198.51.100.2"))).setRemoteAddr("203.0.113.3").build();

        Map<String, Object> parameters = saveSpam(new HttpServletRequestWrapper(requestStub), -1);

        assertFalse(parameters.containsKey("ip"));
        verify(this.model, never()).logSpamAddress(any());
    }

    private Map<String, Object> saveSpam(String xffHeaderValue, int xffHeaderIPPosition, String remoteAddress)
        throws Exception
    {
        HttpServletRequest httpServletRequest = mock(HttpServletRequest.class);
        when(httpServletRequest.getHeader("X-Forwarded-For")).thenReturn(xffHeaderValue);
        when(httpServletRequest.getRemoteAddr()).thenReturn(remoteAddress);
        return saveSpam(httpServletRequest, xffHeaderIPPosition);
    }

    private Map<String, Object> saveSpam(HttpServletRequest httpServletRequest, int xffHeaderIPPosition)
        throws Exception
    {
        when(this.container.getRequest()).thenReturn(new ServletRequest(httpServletRequest));
        when(this.model.getXFFHeaderIPPosition()).thenReturn(xffHeaderIPPosition);

        XWikiContext xcontext = setUpSave();
        when(this.checker.isSpam(any(Reader.class), any(Map.class))).thenReturn(new SpamCheckerResult(true));

        DocumentReference documentReference = new DocumentReference("wiki", "space", "page");
        this.listener.onEvent(new DocumentUpdatingEvent(), createDocument(documentReference), xcontext);

        ArgumentCaptor<Map<String, Object>> parametersCaptor = ArgumentCaptor.forClass(Map.class);
        verify(this.checker).isSpam(any(Reader.class), parametersCaptor.capture());
        // A spam result without matched content means that the IP address is the one of a spammer.
        SpamLogEntry entry = getLogEntry();
        assertEquals(SpamLogEntry.Reason.IP_ADDRESS, entry.getReason());
        assertEquals(parametersCaptor.getValue().get("ip"), entry.getIP());
        return parametersCaptor.getValue();
    }
}
