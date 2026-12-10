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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;

import org.eclipse.jetty.security.authentication.SessionAuthentication;
import org.eclipse.jetty.server.UserIdentity;
import org.eclipse.jetty.server.handler.ContextHandler;
import org.eclipse.jetty.util.security.Credential;
import org.eclipse.jetty.util.security.Password;
import org.junit.Test;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.sameInstance;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertThat;
import static org.junit.Assert.assertTrue;

/**
 * Tests that the credentials of a user are only serialized with a
 * {@link SessionAuthentication} if explicitly configured to do so.
 */
public class SessionAuthenticationTest
{
    private static final String SECRET = "S3ssionAuthS3cretPassw0rd";
    private static final String TOKEN = "S3ssionAuthT0kenValue";

    private static byte[] serialize(Object object) throws IOException
    {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(baos))
        {
            oos.writeObject(object);
        }
        return baos.toByteArray();
    }

    private static String asString(byte[] bytes)
    {
        return new String(bytes, StandardCharsets.ISO_8859_1);
    }

    /**
     * @return true if the serialized bytes contain the secret, either as a
     * serialized String or as the UTF-16 chars of a serialized char[].
     */
    private static boolean containsSecret(byte[] bytes, String secret)
    {
        String data = asString(bytes);
        return data.contains(secret) || data.contains(new String(secret.getBytes(StandardCharsets.UTF_16BE), StandardCharsets.ISO_8859_1));
    }

    private static SessionAuthentication deserialize(ContextHandler contextHandler, byte[] bytes)
    {
        AtomicReference<Object> result = new AtomicReference<>();
        contextHandler.handle(() ->
        {
            try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(bytes)))
            {
                result.set(ois.readObject());
            }
            catch (Exception e)
            {
                result.set(e);
            }
        });
        if (result.get() instanceof Exception)
            throw new AssertionError("Unable to deserialize SessionAuthentication", (Exception)result.get());
        assertThat(result.get(), instanceOf(SessionAuthentication.class));
        return (SessionAuthentication)result.get();
    }

    private static UserIdentity login(HashLoginService loginService)
    {
        UserIdentity user = loginService.login("foo", SECRET, null);
        assertNotNull(user);
        return user;
    }

    private static HashLoginService newLoginService(SecurityHandler securityHandler)
    {
        HashLoginService loginService = new HashLoginService("SessionAuthTest");
        loginService.putUser("foo", new Password(SECRET), new String[]{"boss", "worker"});
        securityHandler.setLoginService(loginService);
        securityHandler.setAuthMethod("FORM");
        return loginService;
    }

    private static SessionAuthentication newSessionAuthentication(ContextHandler contextHandler, UserIdentity user, Object credentials)
    {
        AtomicReference<SessionAuthentication> result = new AtomicReference<>();
        contextHandler.handle(() -> result.set(new SessionAuthentication("FORM", user, credentials)));
        assertNotNull(result.get());
        return result.get();
    }

    /**
     * Check that by default the credentials of the user are not serialized with the
     * SessionAuthentication, and the user identity is restored from the name and roles.
     */
    @Test
    public void testSessionAuthenticationCredentialsNotSerialized() throws Exception
    {
        ContextHandler contextHandler = new ContextHandler();
        SecurityHandler securityHandler = new ConstraintSecurityHandler();
        contextHandler.setHandler(securityHandler);
        HashLoginService loginService = newLoginService(securityHandler);

        SessionAuthentication sessionAuth = new SessionAuthentication("FORM", login(loginService), SECRET);
        byte[] bytes = serialize(sessionAuth);
        assertThat(asString(bytes), not(containsString(SECRET)));

        SessionAuthentication restored = deserialize(contextHandler, bytes);
        assertTrue(restored.hasUserIdentity());
        assertEquals("foo", restored.getUserIdentity().getUserPrincipal().getName());
        assertThat(restored.getUserIdentity().getUserPrincipal(), instanceOf(NamePrincipal.class));
        assertNotNull(restored.getUserIdentity().getSubject());
        assertTrue(restored.isUserInRole(null, "boss"));
        assertTrue(restored.isUserInRole(null, "worker"));
        assertFalse(restored.isUserInRole(null, "admin"));

        // Serializing the restored authentication does not persist any credentials either.
        assertThat(asString(serialize(restored)), not(containsString(SECRET)));
    }

    /**
     * Check that the password of the user is not serialized when it is held as a
     * char[] or as a {@link Credential}, which both carry the password in cleartext.
     */
    @Test
    public void testPasswordCredentialTypesNotSerialized() throws Exception
    {
        ContextHandler contextHandler = new ContextHandler();
        SecurityHandler securityHandler = new ConstraintSecurityHandler();
        contextHandler.setHandler(securityHandler);
        HashLoginService loginService = newLoginService(securityHandler);

        Object[] credentials = new Object[]{SECRET.toCharArray(), new Password(SECRET)};
        for (Object credential : credentials)
        {
            SessionAuthentication sessionAuth = newSessionAuthentication(contextHandler, login(loginService), credential);
            byte[] bytes = serialize(sessionAuth);
            assertFalse(credential.getClass().getName(), containsSecret(bytes, SECRET));

            SessionAuthentication restored = deserialize(contextHandler, bytes);
            assertTrue(restored.hasUserIdentity());
            assertEquals("foo", restored.getUserIdentity().getUserPrincipal().getName());
            assertTrue(restored.isUserInRole(null, "boss"));
        }
    }

    /**
     * Check that the credentials are only serialized if explicitly configured, in which
     * case the user is logged in again when the SessionAuthentication is deserialized.
     */
    @Test
    public void testSessionAuthenticationPersistCredentials() throws Exception
    {
        ContextHandler contextHandler = new ContextHandler();
        SecurityHandler securityHandler = new ConstraintSecurityHandler();
        contextHandler.setHandler(securityHandler);
        HashLoginService loginService = newLoginService(securityHandler);
        securityHandler.setPersistAuthenticationCredentials(true);

        SessionAuthentication sessionAuth = new SessionAuthentication("FORM", login(loginService), SECRET, true);
        byte[] bytes = serialize(sessionAuth);
        assertThat(asString(bytes), containsString(SECRET));

        SessionAuthentication restored = deserialize(contextHandler, bytes);
        assertTrue(restored.hasUserIdentity());
        assertEquals("foo", restored.getUserIdentity().getUserPrincipal().getName());
        assertThat(restored.getUserIdentity().getUserPrincipal(), instanceOf(MappedLoginService.KnownUser.class));
        assertTrue(restored.isUserInRole(null, "boss"));
        assertFalse(restored.isUserInRole(null, "admin"));
    }

    @Test
    public void testSessionAuthenticationWithoutCredentialsRestoredFromRoles() throws Exception
    {
        ContextHandler contextHandler = new ContextHandler();
        SecurityHandler securityHandler = new ConstraintSecurityHandler();
        contextHandler.setHandler(securityHandler);
        HashLoginService loginService = newLoginService(securityHandler);

        SessionAuthentication sessionAuth = new SessionAuthentication("FORM", login(loginService), SECRET, false);
        byte[] bytes = serialize(sessionAuth);
        assertThat(asString(bytes), not(containsString(SECRET)));

        securityHandler.setPersistAuthenticationCredentials(true);
        SessionAuthentication restored = deserialize(contextHandler, bytes);
        assertTrue(restored.hasUserIdentity());
        assertThat(restored.getUserIdentity().getUserPrincipal(), instanceOf(NamePrincipal.class));
        assertTrue(restored.isUserInRole(null, "boss"));
        assertTrue(restored.isUserInRole(null, "worker"));
    }

    /**
     * Check that a SessionAuthentication persisted before the roles were serialized (which
     * always contains the credentials) is restored by logging in again, and that the
     * credentials are no longer persisted when it is serialized again.
     */
    @Test
    public void testLegacySessionAuthenticationRestored() throws Exception
    {
        ContextHandler contextHandler = new ContextHandler();
        SecurityHandler securityHandler = new ConstraintSecurityHandler();
        contextHandler.setHandler(securityHandler);
        HashLoginService loginService = newLoginService(securityHandler);

        // Simulate the legacy serialized form, which has no roles but has the credentials.
        SessionAuthentication sessionAuth = new SessionAuthentication("FORM", login(loginService), SECRET, true);
        Field roles = SessionAuthentication.class.getDeclaredField("_roles");
        roles.setAccessible(true);
        roles.set(sessionAuth, null);
        Field userIdentity = AbstractUserAuthentication.class.getDeclaredField("_userIdentity");
        userIdentity.setAccessible(true);
        userIdentity.set(sessionAuth, null);
        byte[] bytes = serialize(sessionAuth);
        assertThat(asString(bytes), containsString(SECRET));

        SessionAuthentication restored = deserialize(contextHandler, bytes);
        assertTrue(restored.hasUserIdentity());
        assertEquals("foo", restored.getUserIdentity().getUserPrincipal().getName());
        assertTrue(restored.isUserInRole(null, "boss"));

        // The credentials are not persisted again.
        byte[] reserialized = serialize(restored);
        assertThat(asString(reserialized), not(containsString(SECRET)));

        // The roles are now persisted, so it is restored again without the credentials.
        SessionAuthentication restoredAgain = deserialize(contextHandler, reserialized);
        assertTrue(restoredAgain.hasUserIdentity());
        assertEquals("foo", restoredAgain.getUserIdentity().getUserPrincipal().getName());
        assertTrue(restoredAgain.isUserInRole(null, "boss"));
        assertTrue(restoredAgain.isUserInRole(null, "worker"));
    }

    @Test
    public void testDefaultConfigurationPasswordNotPersistedRolesRestored() throws Exception
    {
        ContextHandler contextHandler = new ContextHandler();
        SecurityHandler securityHandler = new ConstraintSecurityHandler();
        contextHandler.setHandler(securityHandler);
        HashLoginService loginService = newLoginService(securityHandler);

        SessionAuthentication sessionAuth = newSessionAuthentication(contextHandler, login(loginService), SECRET);
        byte[] bytes = serialize(sessionAuth);
        assertThat(asString(bytes), not(containsString(SECRET)));

        SessionAuthentication restored = deserialize(contextHandler, bytes);
        assertTrue(restored.hasUserIdentity());
        assertEquals("foo", restored.getUserIdentity().getUserPrincipal().getName());
        assertThat(restored.getUserIdentity().getUserPrincipal(), instanceOf(NamePrincipal.class));
        assertTrue(restored.isUserInRole(null, "boss"));
        assertTrue(restored.isUserInRole(null, "worker"));
        assertFalse(restored.isUserInRole(null, "admin"));
    }

    @Test
    public void testNonPasswordCredentialsPersistedByDefault() throws Exception
    {
        ContextHandler contextHandler = new ContextHandler();
        SecurityHandler securityHandler = new ConstraintSecurityHandler();
        contextHandler.setHandler(securityHandler);
        HashLoginService loginService = new HashLoginService("SessionAuthTest");
        TokenCredential tokenCredential = new TokenCredential(new Token(TOKEN));
        loginService.putUser("foo", tokenCredential, new String[]{"boss", "worker"});
        securityHandler.setLoginService(loginService);
        securityHandler.setAuthMethod("FORM");

        Token token = new Token(TOKEN);
        UserIdentity user = loginService.login("foo", token, null);
        assertNotNull(user);

        SessionAuthentication sessionAuth = newSessionAuthentication(contextHandler, user, token);
        byte[] bytes = serialize(sessionAuth);
        assertThat(asString(bytes), containsString(TOKEN));

        SessionAuthentication restored = deserialize(contextHandler, bytes);
        assertTrue(restored.hasUserIdentity());
        assertEquals("foo", restored.getUserIdentity().getUserPrincipal().getName());
        assertThat(restored.getUserIdentity().getUserPrincipal(), instanceOf(MappedLoginService.KnownUser.class));
        assertEquals(token, tokenCredential.getLastChecked());
        assertThat(tokenCredential.getLastChecked(), not(sameInstance((Object)token)));
        assertTrue(restored.isUserInRole(null, "boss"));
        assertFalse(restored.isUserInRole(null, "admin"));
    }

    @Test
    public void testThreeArgConstructorHonoursPersistAuthenticationCredentials() throws Exception
    {
        ContextHandler contextHandler = new ContextHandler();
        SecurityHandler securityHandler = new ConstraintSecurityHandler();
        contextHandler.setHandler(securityHandler);
        HashLoginService loginService = newLoginService(securityHandler);
        securityHandler.setPersistAuthenticationCredentials(true);

        SessionAuthentication sessionAuth = newSessionAuthentication(contextHandler, login(loginService), SECRET);
        byte[] bytes = serialize(sessionAuth);
        assertThat(asString(bytes), containsString(SECRET));

        SessionAuthentication restored = deserialize(contextHandler, bytes);
        assertTrue(restored.hasUserIdentity());
        assertEquals("foo", restored.getUserIdentity().getUserPrincipal().getName());
        assertThat(restored.getUserIdentity().getUserPrincipal(), instanceOf(MappedLoginService.KnownUser.class));
        assertTrue(restored.isUserInRole(null, "boss"));
        assertFalse(restored.isUserInRole(null, "admin"));
    }

    public static class Token implements Serializable
    {
        private static final long serialVersionUID = 1L;

        private final String _value;

        public Token(String value)
        {
            _value = value;
        }

        @Override
        public boolean equals(Object o)
        {
            return o instanceof Token && Objects.equals(_value, ((Token)o)._value);
        }

        @Override
        public int hashCode()
        {
            return Objects.hashCode(_value);
        }
    }

    public static class TokenCredential extends Credential
    {
        private static final long serialVersionUID = 1L;

        private final Token _token;
        private transient Object _lastChecked;

        public TokenCredential(Token token)
        {
            _token = token;
        }

        @Override
        public boolean check(Object credentials)
        {
            _lastChecked = credentials;
            return _token.equals(credentials);
        }

        public Object getLastChecked()
        {
            return _lastChecked;
        }
    }
}
