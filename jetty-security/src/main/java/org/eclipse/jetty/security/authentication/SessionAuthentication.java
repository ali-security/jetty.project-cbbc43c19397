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


package org.eclipse.jetty.security.authentication;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.security.Principal;
import java.util.LinkedHashSet;
import java.util.Set;

import javax.security.auth.Subject;
import javax.servlet.http.HttpSession;
import javax.servlet.http.HttpSessionActivationListener;
import javax.servlet.http.HttpSessionBindingEvent;
import javax.servlet.http.HttpSessionBindingListener;
import javax.servlet.http.HttpSessionEvent;

import org.eclipse.jetty.security.AbstractUserAuthentication;
import org.eclipse.jetty.security.Authenticator;
import org.eclipse.jetty.security.ConstraintAware;
import org.eclipse.jetty.security.DefaultUserIdentity;
import org.eclipse.jetty.security.IdentityService;
import org.eclipse.jetty.security.LoginService;
import org.eclipse.jetty.security.MappedLoginService.RolePrincipal;
import org.eclipse.jetty.security.NamePrincipal;
import org.eclipse.jetty.security.SecurityHandler;
import org.eclipse.jetty.server.UserIdentity;
import org.eclipse.jetty.server.session.AbstractSession;
import org.eclipse.jetty.util.log.Log;
import org.eclipse.jetty.util.log.Logger;
import org.eclipse.jetty.util.security.Credential;

public class SessionAuthentication extends AbstractUserAuthentication implements Serializable, HttpSessionActivationListener, HttpSessionBindingListener
{
    private static final Logger LOG = Log.getLogger(SessionAuthentication.class);

    private static final long serialVersionUID = -4643200685888258706L;



    public final static String __J_AUTHENTICATED="org.eclipse.jetty.security.UserIdentity";

    private transient HttpSession _session;
    private transient boolean _persistAuthenticationCredentials;
    private final String _name;
    private final Object _credentials;
    private final String[] _roles;

    public SessionAuthentication(String method, UserIdentity userIdentity, Object credentials)
    {
        this(method, userIdentity, credentials, isPersistAuthenticationCredentials(SecurityHandler.getCurrentSecurityHandler()));
    }

    /**
     * @param method the authentication method
     * @param userIdentity the authenticated user identity
     * @param credentials the credentials used to authenticate the user
     * @param serializeCredentials true if the credentials should be persisted (in cleartext)
     * when this SessionAuthentication is serialized
     */
    public SessionAuthentication(String method, UserIdentity userIdentity, Object credentials, boolean serializeCredentials)
    {
        super(method, userIdentity);
        _name=userIdentity.getUserPrincipal().getName();
        _roles=getRoles(userIdentity);
        _credentials=credentials;
        _persistAuthenticationCredentials=serializeCredentials;
    }

    /**
     * @return true if this SessionAuthentication has a {@link UserIdentity}. A deserialized
     * SessionAuthentication that could not be restored has no UserIdentity and is not valid.
     */
    public boolean hasUserIdentity()
    {
        return _userIdentity != null;
    }

    private void readObject(ObjectInputStream stream)
        throws IOException, ClassNotFoundException
    {
        stream.defaultReadObject();

        SecurityHandler security=SecurityHandler.getCurrentSecurityHandler();
        if (security==null)
            throw new IllegalStateException("!SecurityHandler");

        LoginService login_service=null;
        Authenticator authenticator=security.getAuthenticator();
        if (authenticator instanceof LoginAuthenticator)
            login_service=((LoginAuthenticator)authenticator).getLoginService();
        if (login_service==null)
            login_service=security.getLoginService();
        _persistAuthenticationCredentials=isPersistAuthenticationCredentials(security);

        // If _roles is null, it is an old SessionAuthentication, and we should re-login with the LoginService.
        if (_credentials!=null || _roles==null)
        {
            if (login_service==null)
                throw new IllegalStateException("!LoginService");

            _userIdentity=login_service.login(_name,_credentials, null);
            LOG.debug("Deserialized and relogged in {}",this);
        }
        else
        {
            IdentityService identity_service=(login_service==null)?null:login_service.getIdentityService();
            if (identity_service==null)
                identity_service=security.getIdentityService();
            if (identity_service==null)
                throw new IllegalStateException("!IdentityService");

            Subject subject = new Subject();
            NamePrincipal principal = new NamePrincipal(_name);
            subject.getPrincipals().add(principal);
            for (String role : _roles)
            {
                if (role != null)
                    subject.getPrincipals().add(new RolePrincipal(role));
            }
            subject.setReadOnly();

            _userIdentity=identity_service.newUserIdentity(subject, principal, _roles.clone());
            LOG.debug("Deserialized {}",this);
        }
    }

    private void writeObject(ObjectOutputStream out) throws IOException
    {
        ObjectOutputStream.PutField fields = out.putFields();
        fields.put("_name", _name);
        fields.put("_credentials", (_persistAuthenticationCredentials || !isPasswordCredential(_credentials)) ? _credentials : null);
        String[] roles = _roles;
        // A legacy SessionAuthentication restored by re-login has no roles, so obtain them from the UserIdentity.
        if (roles == null && _userIdentity != null)
            roles = getRoles(_userIdentity);
        fields.put("_roles", roles);
        out.writeFields();
    }

    private static boolean isPersistAuthenticationCredentials(SecurityHandler securityHandler)
    {
        if (securityHandler == null)
            return false;
        Authenticator authenticator = securityHandler.getAuthenticator();
        // Sessions may be restored from a store (eg HashSessionManager) before the SecurityHandler is started,
        // in which case a LoginAuthenticator is not (yet) configured from the SecurityHandler.
        if (authenticator instanceof LoginAuthenticator && securityHandler.isStarted())
            return ((LoginAuthenticator)authenticator).isPersistAuthenticationCredentials();
        return securityHandler.isPersistAuthenticationCredentials();
    }

    private static boolean isPasswordCredential(Object credentials)
    {
        return credentials instanceof String || credentials instanceof char[] || credentials instanceof Credential;
    }

    /**
     * Get the roles of a {@link UserIdentity}, so that the user identity can be
     * restored from a persisted session without the credentials of the user.
     *
     * @param userIdentity the user identity
     * @return the roles of the user identity
     */
    private static String[] getRoles(UserIdentity userIdentity)
    {
        if (userIdentity instanceof DefaultUserIdentity)
            return ((DefaultUserIdentity)userIdentity).getRoles();

        Set<String> roles = new LinkedHashSet<>();

        // Extract any RolePrincipal names from the Subject.
        Subject subject = userIdentity.getSubject();
        if (subject != null)
        {
            for (Principal principal : subject.getPrincipals())
            {
                if (principal instanceof RolePrincipal && userIdentity.isUserInRole(principal.getName(), null))
                    roles.add(principal.getName());
            }
        }

        // Run through the list of roles known by the SecurityHandler and verify with isUserInRole.
        SecurityHandler securityHandler = SecurityHandler.getCurrentSecurityHandler();
        if (securityHandler instanceof ConstraintAware)
        {
            Set<String> knownRoles = ((ConstraintAware)securityHandler).getRoles();
            if (knownRoles != null)
            {
                for (String role : knownRoles)
                {
                    if (role != null && userIdentity.isUserInRole(role, null))
                        roles.add(role);
                }
            }
        }

        return roles.toArray(new String[0]);
    }

    public void logout()
    {
        if (_session!=null && _session.getAttribute(__J_AUTHENTICATED)!=null)
            _session.removeAttribute(__J_AUTHENTICATED);

        doLogout();
    }

    private void doLogout()
    {
        SecurityHandler security=SecurityHandler.getCurrentSecurityHandler();
        if (security!=null)
            security.logout(this);
        if (_session!=null)
            _session.removeAttribute(AbstractSession.SESSION_CREATED_SECURE);
    }

    @Override
    public String toString()
    {
        return String.format("%s@%x{%s,%s}",this.getClass().getSimpleName(),hashCode(),_session==null?"-":_session.getId(),_userIdentity);
    }

    @Override
    public void sessionWillPassivate(HttpSessionEvent se)
    {
       
    }

    @Override
    public void sessionDidActivate(HttpSessionEvent se)
    {
        if (_session==null)
        {
            _session=se.getSession();
        }
    }

    @Override
    public void valueBound(HttpSessionBindingEvent event)
    {
        if (_session==null)
        {
            _session=event.getSession();
        }
    }

    @Override
    public void valueUnbound(HttpSessionBindingEvent event)
    {
        doLogout();
    }

}
