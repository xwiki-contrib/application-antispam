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

import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.inject.Singleton;

import org.xwiki.component.annotation.Component;
import org.xwiki.livedata.LiveDataConfiguration;
import org.xwiki.livedata.LiveDataConfigurationResolver;
import org.xwiki.livedata.LiveDataEntryDescriptor;
import org.xwiki.livedata.LiveDataException;
import org.xwiki.livedata.LiveDataMeta;
import org.xwiki.livedata.LiveDataPropertyDescriptorStore;
import org.xwiki.livedata.LiveDataSelectionConfiguration;

/**
 * Completes the configuration of the tables displaying the recent changes, which the Live Data macro replaces with the
 * one returned: the properties of the changes, identified by their {@code id} property, without the selection of the
 * Live Data, since the page displaying the changes has its own checkboxes.
 *
 * @version $Id$
 * @since 1.14.0
 */
@Component
@Named(EventsLiveDataSource.ID)
@Singleton
public class EventsLiveDataConfigurationResolver implements LiveDataConfigurationResolver<LiveDataConfiguration>
{
    @Inject
    @Named(EventsLiveDataSource.ID)
    private LiveDataPropertyDescriptorStore propertyStore;

    @Override
    public LiveDataConfiguration resolve(LiveDataConfiguration input) throws LiveDataException
    {
        LiveDataMeta meta = input.getMeta();
        if (meta == null) {
            meta = new LiveDataMeta();
            input.setMeta(meta);
        }
        if (meta.getPropertyDescriptors() == null || meta.getPropertyDescriptors().isEmpty()) {
            meta.setPropertyDescriptors(this.propertyStore.get());
        }
        if (meta.getEntryDescriptor() == null) {
            meta.setEntryDescriptor(new LiveDataEntryDescriptor());
        }
        if (meta.getEntryDescriptor().getIdProperty() == null) {
            meta.getEntryDescriptor().setIdProperty(EventsLiveDataEntryStore.ID);
        }
        LiveDataSelectionConfiguration selection = new LiveDataSelectionConfiguration();
        selection.setEnabled(false);
        meta.setSelection(selection);
        return input;
    }
}
