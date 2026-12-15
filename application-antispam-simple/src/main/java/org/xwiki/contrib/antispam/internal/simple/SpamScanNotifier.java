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

import org.xwiki.component.annotation.Role;
import org.xwiki.contrib.antispam.SpamLogEntry;

/**
 * Sends the spam found by a scan to the configured email addresses, so that admins notice it, in particular the spam
 * to review.
 *
 * @version $Id$
 * @since 1.14.0
 */
@Role
public interface SpamScanNotifier
{
    /**
     * Send the spam found by a scan, if any, to the configured email addresses, if any. Failing to send it is logged.
     *
     * @param entries the spam found by the scan
     */
    void notify(List<SpamLogEntry> entries);
}
