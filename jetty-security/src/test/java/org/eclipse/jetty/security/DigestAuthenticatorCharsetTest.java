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

import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.eclipse.jetty.security.authentication.DigestAuthenticator;
import org.eclipse.jetty.server.Connector;
import org.eclipse.jetty.server.LocalConnector;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.handler.AbstractHandler;
import org.eclipse.jetty.server.handler.ContextHandler;
import org.eclipse.jetty.server.session.SessionHandler;
import org.eclipse.jetty.util.TypeUtil;
import org.eclipse.jetty.util.security.Constraint;
import org.eclipse.jetty.util.security.Password;
import org.hamcrest.Matchers;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

/**
 * <p>Tests that HTTP Digest credentials are hashed with UTF-8 rather than with ISO-8859-1.</p>
 * <p>Hashing the credentials with ISO-8859-1 replaces every character that is not
 * representable in ISO-8859-1 with {@code '?'}, so that many distinct passwords
 * collapse onto the same hash, allowing an attacker that only knows the collapsed
 * form of the password (or that replays a digest computed with ISO-8859-1) to
 * authenticate as the user.</p>
 */
public class DigestAuthenticatorCharsetTest
{
    private static final String REALM = "TestRealm";
    private static final String USER = "user";
    private static final String URI = "/ctx/auth/info";
    private static final String CNONCE = "1234567890";
    private static final Pattern NONCE_PATTERN = Pattern.compile("nonce=\"([^\"]*)\",");

    // @checkstyle-disable-check : AvoidEscapedUnicodeCharactersCheck
    /**
     * The password from the advisory, written with Unicode escapes so that
     * this source file remains pure ASCII.
     */
    private static final String UTF8_PASSWORD = "\u6211\u7231Java!\u5BC6\u7801123\u2605";

    /**
     * What {@link #UTF8_PASSWORD} collapses to when encoded with ISO-8859-1:
     * every non ISO-8859-1 character becomes {@code '?'}.
     */
    private static final String COLLISION_PASSWORD = "??Java!??123?";

    private static final String ASCII_PASSWORD = "password";

    private Server _server;
    private LocalConnector _connector;

    @Before
    public void startServer() throws Exception
    {
        _server = new Server();
        _connector = new LocalConnector(_server);
        _server.setConnectors(new Connector[]{_connector});

        ContextHandler context = new ContextHandler();
        context.setContextPath("/ctx");
        _server.setHandler(context);

        SessionHandler session = new SessionHandler();
        context.setHandler(session);

        HashLoginService loginService = new HashLoginService(REALM);
        loginService.putUser(USER, new Password(UTF8_PASSWORD), new String[]{"user"});
        loginService.putUser("ascii", new Password(ASCII_PASSWORD), new String[]{"user"});
        _server.addBean(loginService);

        Constraint constraint = new Constraint();
        constraint.setAuthenticate(true);
        constraint.setName("auth");
        constraint.setRoles(new String[]{Constraint.ANY_ROLE});
        ConstraintMapping mapping = new ConstraintMapping();
        mapping.setPathSpec("/auth/*");
        mapping.setConstraint(constraint);

        Set<String> knownRoles = new HashSet<>();
        knownRoles.add("user");

        ConstraintSecurityHandler security = new ConstraintSecurityHandler();
        security.setLoginService(loginService);
        security.setAuthenticator(new DigestAuthenticator());
        List<ConstraintMapping> mappings = Arrays.asList(mapping);
        security.setConstraintMappings(mappings, knownRoles);
        security.setHandler(new AbstractHandler()
        {
            @Override
            public void handle(String target, Request baseRequest, HttpServletRequest request, HttpServletResponse response) throws IOException, ServletException
            {
                baseRequest.setHandled(true);
                response.setStatus(HttpServletResponse.SC_OK);
                response.getWriter().println("OK");
            }
        });
        session.setHandler(security);

        _server.start();
    }

    @After
    public void stopServer() throws Exception
    {
        _server.stop();
    }

    @Test
    public void testCorrectPasswordAuthenticates() throws Exception
    {
        String nonce = requestNonce();
        String digest = digest(nonce, USER, UTF8_PASSWORD, StandardCharsets.UTF_8, "1");
        String response = authorize(USER, nonce, "1", digest);
        Assert.assertThat(response, Matchers.startsWith("HTTP/1.1 200 OK"));
    }

    /**
     * The attacker only knows the ISO-8859-1 collapsed form of the password, and
     * hashes it correctly (with UTF-8). A server that hashes the real password
     * with ISO-8859-1 computes exactly the same hash, so the attacker would be
     * able to authenticate without knowing the real password.
     */
    @Test
    public void testISO88591CollisionPasswordIsRejected() throws Exception
    {
        String nonce = requestNonce();
        String digest = digest(nonce, USER, COLLISION_PASSWORD, StandardCharsets.UTF_8, "1");
        String response = authorize(USER, nonce, "1", digest);
        Assert.assertThat(response, Matchers.startsWith("HTTP/1.1 401 Unauthorized"));
    }

    /**
     * A client that hashes the real password with ISO-8859-1 (the legacy, vulnerable
     * encoding) must not be able to authenticate, because its hash is the hash of a
     * password made of {@code '?'} characters, not the hash of the real password.
     */
    @Test
    public void testISO88591HashedPasswordIsRejected() throws Exception
    {
        String nonce = requestNonce();
        String digest = digest(nonce, USER, UTF8_PASSWORD, StandardCharsets.ISO_8859_1, "1");
        String response = authorize(USER, nonce, "1", digest);
        Assert.assertThat(response, Matchers.startsWith("HTTP/1.1 401 Unauthorized"));
    }

    /**
     * ASCII credentials hash identically with ISO-8859-1 and with UTF-8, so they
     * must keep working.
     */
    @Test
    public void testAsciiPasswordAuthenticates() throws Exception
    {
        String nonce = requestNonce();
        String digest = digest(nonce, "ascii", ASCII_PASSWORD, StandardCharsets.UTF_8, "1");
        String response = authorize("ascii", nonce, "1", digest);
        Assert.assertThat(response, Matchers.startsWith("HTTP/1.1 200 OK"));
    }

    @Test
    public void testWrongPasswordIsRejected() throws Exception
    {
        String nonce = requestNonce();
        String digest = digest(nonce, USER, UTF8_PASSWORD + "x", StandardCharsets.UTF_8, "1");
        String response = authorize(USER, nonce, "1", digest);
        Assert.assertThat(response, Matchers.startsWith("HTTP/1.1 401 Unauthorized"));
    }

    private String requestNonce() throws Exception
    {
        String response = _connector.getResponse("GET " + URI + " HTTP/1.0\r\n\r\n");
        Assert.assertThat(response, Matchers.startsWith("HTTP/1.1 401 Unauthorized"));
        Assert.assertThat(response, Matchers.containsString("charset=UTF-8"));
        Matcher matcher = NONCE_PATTERN.matcher(response);
        Assert.assertTrue(matcher.find());
        return matcher.group(1);
    }

    private String authorize(String username, String nonce, String nc, String digest) throws Exception
    {
        return _connector.getResponse("GET " + URI + " HTTP/1.0\r\n" +
            "Authorization: Digest username=\"" + username + "\", qop=auth, cnonce=\"" + CNONCE + "\", " +
            "uri=\"" + URI + "\", realm=\"" + REALM + "\", " +
            "nc=" + nc + ", " +
            "nonce=\"" + nonce + "\", " +
            "response=\"" + digest + "\"\r\n" +
            "\r\n");
    }

    /**
     * Computes the {@code response} parameter of the {@code Authorization} header,
     * hashing A1 (which is the only part that contains the password) with the given
     * charset.
     */
    private String digest(String nonce, String username, String password, Charset a1Charset, String nc) throws Exception
    {
        MessageDigest md = MessageDigest.getInstance("MD5");

        // calc A1 digest
        String a1 = username + ":" + REALM + ":" + password;
        byte[] ha1 = md.digest(a1.getBytes(a1Charset));

        // calc A2 digest, A2 is always US-ASCII here
        String a2 = "GET:" + URI;
        byte[] ha2 = md.digest(a2.getBytes(StandardCharsets.UTF_8));

        // calc response, A3 is always US-ASCII here
        String a3 = TypeUtil.toString(ha1, 16) + ":" +
            nonce + ":" + nc + ":" + CNONCE + ":auth:" +
            TypeUtil.toString(ha2, 16);
        return TypeUtil.toString(md.digest(a3.getBytes(StandardCharsets.UTF_8)), 16);
    }
}
