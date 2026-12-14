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

import jakarta.inject.Named;

import org.junit.jupiter.api.Test;
import org.xwiki.livedata.LiveDataConfiguration;
import org.xwiki.livedata.LiveDataPropertyDescriptor;
import org.xwiki.livedata.LiveDataPropertyDescriptorStore;
import org.xwiki.livedata.LiveDataQuery;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link EventsLiveDataConfigurationResolver}.
 *
 * @version $Id$
 */
@ComponentTest
class EventsLiveDataConfigurationResolverTest
{
    @InjectMockComponents
    private EventsLiveDataConfigurationResolver resolver;

    @MockComponent
    @Named("antispamEvents")
    private LiveDataPropertyDescriptorStore propertyStore;

    @Test
    void resolve() throws Exception
    {
        LiveDataPropertyDescriptor property = new LiveDataPropertyDescriptor();
        property.setId("date");
        when(this.propertyStore.get()).thenReturn(List.of(property));

        LiveDataConfiguration input = new LiveDataConfiguration();
        input.setQuery(new LiveDataQuery());
        input.getQuery().setSource(new LiveDataQuery.Source("antispamEvents"));

        LiveDataConfiguration configuration = this.resolver.resolve(input);

        // The returned configuration replaces the given one, so it must keep its query (e.g. its source).
        assertEquals("antispamEvents", configuration.getQuery().getSource().getId());
        // The Live Data macro needs the properties to display the changes.
        assertEquals(List.of(property), List.copyOf(configuration.getMeta().getPropertyDescriptors()));
        assertEquals("id", configuration.getMeta().getEntryDescriptor().getIdProperty());
        // The page displaying the changes has its own checkboxes.
        assertFalse(configuration.getMeta().getSelection().isEnabled());
    }
}
