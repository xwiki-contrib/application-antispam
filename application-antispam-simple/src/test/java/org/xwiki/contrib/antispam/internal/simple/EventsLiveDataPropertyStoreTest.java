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

import java.util.List;

import org.junit.jupiter.api.Test;
import org.xwiki.livedata.LiveDataPropertyDescriptor;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Unit tests for {@link EventsLiveDataPropertyStore}.
 *
 * @version $Id$
 */
@ComponentTest
class EventsLiveDataPropertyStoreTest
{
    @InjectMockComponents
    private EventsLiveDataPropertyStore store;

    @Test
    void get()
    {
        List<LiveDataPropertyDescriptor> properties = List.copyOf(this.store.get());

        assertEquals(List.of("select", "date", "page", "author", "type", "wiki", "actions", "id"),
            properties.stream().map(LiveDataPropertyDescriptor::getId).toList());
        // The properties that the entry store sorts and filters.
        assertEquals(List.of("date", "page", "author", "type"),
            properties.stream().filter(LiveDataPropertyDescriptor::isSortable).map(LiveDataPropertyDescriptor::getId)
                .toList());
        assertEquals(List.of("date", "page", "author", "type", "wiki"),
            properties.stream().filter(LiveDataPropertyDescriptor::isFilterable)
                .map(LiveDataPropertyDescriptor::getId).toList());
        assertEquals(List.of("date", "text", "text", "text", "text"), properties.stream()
            .filter(LiveDataPropertyDescriptor::isFilterable).map(property -> property.getFilter().getId()).toList());
        // The cells hold HTML, escaped by the entry store, except the actions and the identifier, which is hidden.
        assertEquals(List.of("html", "html", "html", "html", "html", "html", "actions", "text"),
            properties.stream().map(property -> property.getDisplayer().getId()).toList());
        // Only the action declared by the page displaying the changes.
        assertEquals(List.of("reviewedUpTo"), properties.get(6).getDisplayer().getParameters().get("actions"));
        assertEquals(List.of("id"), properties.stream().filter(property -> !property.isVisible())
            .map(LiveDataPropertyDescriptor::getId).toList());
    }
}
