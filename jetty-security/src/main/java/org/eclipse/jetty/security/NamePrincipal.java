//
//  ========================================================================
//  Copyright (c) 1995-2018 Mort Bay Consulting Pty. Ltd.
//  ------------------------------------------------------------------------
//  All rights reserved. This program and the accompanying materials
//  are made available under the terms of the Eclipse Public License v1.0
//  and Apache License v2.0 which accompanies this distribution.
//
//      The Eclipse Public License is available at
//      http://www.eclipse.org/legal/epl-v10.html
//
//      The Apache License v2.0 is available at
//      http://www.opensource.org/licenses/apache2.0.php
//
//  You may elect to redistribute this code under either of these licenses.
//  ========================================================================
//

package org.eclipse.jetty.security;

import java.io.Serializable;
import java.security.Principal;

/**
 * A {@link Principal} that only carries a name.
 * <p>
 * Used when a user identity is restored (for example from a persisted session)
 * without the credentials that were used to authenticate the user.
 */
public class NamePrincipal implements Principal, Serializable
{
    private static final long serialVersionUID = 4932870215749523126L;

    private final String _name;

    public NamePrincipal(String name)
    {
        _name = name;
    }

    @Override
    public String getName()
    {
        return _name;
    }

    @Override
    public String toString()
    {
        return String.format("%s[%s]@%x", getClass().getSimpleName(), getName(), hashCode());
    }
}
