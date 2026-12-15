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
import org.xwiki.livedata.LiveDataEntryStore;
import org.xwiki.livedata.LiveDataPropertyDescriptorStore;
import org.xwiki.livedata.LiveDataSource;

/**
 * The recent changes of the wikis, for reviewing them on the AntiSpam home page. The source parameters select the
 * changes: {@code reviewedUpTo} (a number of milliseconds) to only list the ones made after, {@code user} (a
 * serialized user reference) to only list the ones of a user, and {@code filterKnownUsers}, {@code filterUserPages},
 * {@code filterAntispamPages} and {@code filterPlaygrounds} ({@code true}) to hide some of them.
 *
 * @version $Id$
 * @since 1.14.0
 */
@Component
@Named(EventsLiveDataSource.ID)
@Singleton
public class EventsLiveDataSource implements LiveDataSource
{
    /**
     * The identifier of the source.
     */
    public static final String ID = "antispamEvents";

    @Inject
    @Named(ID)
    private LiveDataEntryStore entryStore;

    @Inject
    @Named(ID)
    private LiveDataPropertyDescriptorStore propertyStore;

    @Override
    public LiveDataEntryStore getEntries()
    {
        return this.entryStore;
    }

    @Override
    public LiveDataPropertyDescriptorStore getProperties()
    {
        return this.propertyStore;
    }
}
