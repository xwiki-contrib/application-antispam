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

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import jakarta.inject.Named;
import jakarta.inject.Singleton;

import org.xwiki.component.annotation.Component;
import org.xwiki.livedata.LiveDataPropertyDescriptor;
import org.xwiki.livedata.LiveDataPropertyDescriptor.DisplayerDescriptor;
import org.xwiki.livedata.LiveDataPropertyDescriptor.FilterDescriptor;
import org.xwiki.livedata.LiveDataPropertyDescriptorStore;

import static org.xwiki.contrib.antispam.internal.simple.EventsLiveDataEntryStore.ACTIONS;
import static org.xwiki.contrib.antispam.internal.simple.EventsLiveDataEntryStore.AUTHOR;
import static org.xwiki.contrib.antispam.internal.simple.EventsLiveDataEntryStore.DATE;
import static org.xwiki.contrib.antispam.internal.simple.EventsLiveDataEntryStore.ID;
import static org.xwiki.contrib.antispam.internal.simple.EventsLiveDataEntryStore.PAGE;
import static org.xwiki.contrib.antispam.internal.simple.EventsLiveDataEntryStore.SELECT;
import static org.xwiki.contrib.antispam.internal.simple.EventsLiveDataEntryStore.TYPE;
import static org.xwiki.contrib.antispam.internal.simple.EventsLiveDataEntryStore.WIKI;

/**
 * The properties of the recent changes displayed on the AntiSpam home page.
 *
 * @version $Id$
 * @since 1.14.0
 */
@Component
@Named(EventsLiveDataSource.ID)
@Singleton
public class EventsLiveDataPropertyStore implements LiveDataPropertyDescriptorStore
{
    private static final String HTML = "html";

    private static final String TEXT = "text";

    @Override
    public Collection<LiveDataPropertyDescriptor> get()
    {
        List<LiveDataPropertyDescriptor> properties = new ArrayList<>();
        properties.add(create(SELECT, "Select", HTML, null, false));
        properties.add(create(DATE, "Date", HTML, "date", true));
        properties.add(create(PAGE, "Page", HTML, TEXT, true));
        properties.add(create(AUTHOR, "Author", HTML, TEXT, true));
        properties.add(create(TYPE, "Type", HTML, TEXT, true));
        properties.add(create(WIKI, "Wiki", HTML, TEXT, false));
        LiveDataPropertyDescriptor actions = create(ACTIONS, "Actions", ACTIONS, null, false);
        // Only the action of the page displaying the changes, which declares it.
        actions.getDisplayer().setParameter(ACTIONS, List.of("reviewedUpTo"));
        properties.add(actions);
        LiveDataPropertyDescriptor id = create(ID, "Identifier", TEXT, null, false);
        id.setVisible(false);
        properties.add(id);
        return properties;
    }

    private LiveDataPropertyDescriptor create(String id, String name, String displayer, String filter,
        boolean sortable)
    {
        LiveDataPropertyDescriptor property = new LiveDataPropertyDescriptor();
        property.setId(id);
        property.setName(name);
        property.setDisplayer(new DisplayerDescriptor(displayer));
        property.setSortable(sortable);
        property.setFilterable(filter != null);
        if (filter != null) {
            property.setFilter(new FilterDescriptor(filter));
        }
        property.setVisible(true);
        return property;
    }
}
