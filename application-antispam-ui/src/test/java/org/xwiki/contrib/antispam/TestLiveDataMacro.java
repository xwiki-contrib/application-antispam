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

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import jakarta.inject.Named;
import jakarta.inject.Singleton;

import org.xwiki.component.annotation.Component;
import org.xwiki.rendering.block.Block;
import org.xwiki.rendering.block.GroupBlock;
import org.xwiki.rendering.macro.AbstractNoParameterMacro;
import org.xwiki.rendering.transformation.MacroTransformationContext;

/**
 * Stands for the Live Data macro, which isn't available in the page tests: renders its parameters as the attributes
 * ({@code data-<parameter name in lower case>}) of a {@code div} with the {@code test-livedata} class.
 *
 * @version $Id$
 */
@Component
@Named("liveData")
@Singleton
public class TestLiveDataMacro extends AbstractNoParameterMacro
{
    /**
     * Default constructor.
     */
    public TestLiveDataMacro()
    {
        super("Live Data");
    }

    @Override
    public boolean supportsInlineMode()
    {
        return false;
    }

    @Override
    public List<Block> execute(Object parameters, String content, MacroTransformationContext context)
    {
        Map<String, String> attributes = new LinkedHashMap<>();
        attributes.put("class", "test-livedata");
        context.getCurrentMacroBlock().getParameters()
            .forEach((name, value) -> attributes.put("data-" + name.toLowerCase(), value));
        if (content != null) {
            attributes.put("data-content", content);
        }
        return List.of(new GroupBlock(attributes));
    }
}
