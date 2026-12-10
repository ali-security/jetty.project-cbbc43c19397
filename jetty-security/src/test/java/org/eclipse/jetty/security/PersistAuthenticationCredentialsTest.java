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

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.security.authentication.FormAuthenticator;
import org.eclipse.jetty.security.authentication.LoginAuthenticator;
import org.eclipse.jetty.security.authentication.SessionAuthentication;
import org.eclipse.jetty.server.Authentication;
import org.eclipse.jetty.server.LocalConnector;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.UserIdentity;
import org.eclipse.jetty.server.handler.AbstractHandler;
import org.eclipse.jetty.server.handler.ContextHandler;
import org.eclipse.jetty.server.session.HashSessionManager;
import org.eclipse.jetty.server.session.SessionHandler;
import org.eclipse.jetty.toolchain.test.TestingDir;
import org.eclipse.jetty.util.security.Constraint;
import org.eclipse.jetty.util.security.Credential;
import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.junit.Assert.assertThat;

/**
 * Tests that the credentials used to authenticate a user are only persisted
 * with the session if explicitly configured to do so.
 * <p>
 * The sessions are persisted by a {@link HashSessionManager} with a store directory,
 * which saves the sessions when the server is stopped and restores them when it is started.
 */
public class PersistAuthenticationCredentialsTest
{
    private static final String USER = "persistUser";
    private static final String PASSWORD = "Pers1stS3cretPassw0rd";
    private static final String ROLE = "persistRole";
    private static final String ADMIN_ROLE = "persistAdmin";

    @Rule
    public TestingDir testdir = new TestingDir();

    private File _storeDir;
    private LocalConnector _localConnector;
    private Server _server;
    private ConstraintSecurityHandler _securityHandler;
    private HashLoginService _loginService;

    @Before
    public void setup() throws Exception
    {
        _storeDir = testdir.getEmptyPathDir().toFile();

        _server = new Server();
        _localConnector = new LocalConnector(_server);
        _server.addConnector(_localConnector);

        ContextHandler contextHandler = new ContextHandler();
        contextHandler.setContextPath("/ctx");
        HashSessionManager sessionManager = new HashSessionManager();
        sessionManager.setStoreDirectory(_storeDir);
        SessionHandler sessionHandler = new SessionHandler(sessionManager);
        _securityHandler = new ConstraintSecurityHandler();
        // The HashSessionManager saves the session when its id is renewed, which is before the
        // authentication is set on it, so do not renew to only have the session saved on stop.
        _securityHandler.setSessionRenewedOnAuthentication(false);
        contextHandler.setHandler(sessionHandler);
        sessionHandler.setHandler(_securityHandler);
        _securityHandler.setHandler(new AbstractHandler()
        {
            @Override
            public void handle(String target, Request baseRequest, HttpServletRequest request, HttpServletResponse response) throws IOException, ServletException
            {
                baseRequest.setHandled(true);
                response.setStatus(HttpStatus.OK_200);
                response.setContentType("text/plain");
                response.getWriter().println("user=" + request.getRemoteUser());
            }
        });

        _securityHandler.addConstraintMapping(newConstraintMapping("/auth/*", ROLE));
        _securityHandler.addConstraintMapping(newConstraintMapping("/admin/*", ADMIN_ROLE));

        _loginService = new HashLoginService("TestRealm");
        _loginService.putUser(USER, Credential.getCredential(PASSWORD), new String[]{ROLE});
        _securityHandler.setLoginService(_loginService);

        _server.setHandler(contextHandler);
    }

    @After
    public void shutdown() throws Exception
    {
        _server.stop();
    }

    private static ConstraintMapping newConstraintMapping(String pathSpec, String role)
    {
        Constraint constraint = new Constraint();
        constraint.setName(role);
        constraint.setAuthenticate(true);
        constraint.setRoles(new String[]{role});
        ConstraintMapping mapping = new ConstraintMapping();
        mapping.setPathSpec(pathSpec);
        mapping.setConstraint(constraint);
        return mapping;
    }

    private void useTestAuthenticator()
    {
        _securityHandler.setAuthenticator(new LoginAuthenticator()
        {
            @Override
            public String getAuthMethod()
            {
                return "TEST";
            }

            @Override
            public UserIdentity login(String username, Object password, ServletRequest request)
            {
                UserIdentity user = super.login(username, password, request);
                if (user != null)
                {
                    HttpSession session = ((HttpServletRequest)request).getSession(true);
                    Authentication cached = newSessionAuthentication(getAuthMethod(), user, password);
                    session.setAttribute(SessionAuthentication.__J_AUTHENTICATED, cached);
                }
                return user;
            }

            @Override
            public Authentication validateRequest(ServletRequest req, ServletResponse res, boolean mandatory) throws ServerAuthException
            {
                HttpServletRequest request = (HttpServletRequest)req;
                HttpServletResponse response = (HttpServletResponse)res;

                // Look for cached authentication
                HttpSession session = request.getSession(false);
                Authentication authentication = session == null ? null : (Authentication)session.getAttribute(SessionAuthentication.__J_AUTHENTICATED);

                // Has authentication been revoked?
                if (authentication instanceof Authentication.User && _loginService != null && !_loginService.validate(((Authentication.User)authentication).getUserIdentity()))
                {
                    session.removeAttribute(SessionAuthentication.__J_AUTHENTICATED);
                    authentication = null;
                }

                if (authentication != null)
                {
                    response.setHeader("source", "session");
                    return authentication;
                }

                response.setHeader("source", "login");
                UserIdentity userIdentity = login(USER, PASSWORD, request);
                return new UserAuthentication(getAuthMethod(), userIdentity);
            }

            @Override
            public boolean secureResponse(ServletRequest request, ServletResponse response, boolean mandatory, Authentication.User validatedUser)
            {
                return true;
            }
        });
    }

    /**
     * Stop the server, so that the HashSessionManager saves the session to its store directory.
     *
     * @return the data of the single persisted session
     */
    private String stopAndReadSessionData() throws Exception
    {
        _server.stop();
        File[] files = _storeDir.listFiles();
        assertThat("persisted sessions in " + _storeDir, files == null ? 0 : files.length, is(1));
        return new String(Files.readAllBytes(files[0].toPath()), StandardCharsets.ISO_8859_1);
    }

    /**
     * Stop the server and check that the session data contains the persisted SessionAuthentication.
     * The roles are serialized after the credentials, so if the role is in the session data,
     * the credentials field has been written.
     */
    private String stopAndReadSessionAuthentication() throws Exception
    {
        String data = stopAndReadSessionData();
        assertThat(data, containsString(ROLE));
        return data;
    }

    /**
     * A minimal parsed HTTP response.
     */
    private static class SimpleResponse
    {
        private final int _status;
        private final Map<String, String> _headers = new HashMap<>();
        private final String _content;

        private SimpleResponse(String rawResponse)
        {
            int headerEnd = rawResponse.indexOf("\r\n\r\n");
            String head = headerEnd < 0 ? rawResponse : rawResponse.substring(0, headerEnd);
            _content = headerEnd < 0 ? "" : rawResponse.substring(headerEnd + 4);
            String[] lines = head.split("\r\n");
            _status = Integer.parseInt(lines[0].split(" ")[1]);
            for (int i = 1; i < lines.length; i++)
            {
                int colon = lines[i].indexOf(':');
                if (colon > 0)
                    _headers.put(lines[i].substring(0, colon).trim().toLowerCase(Locale.ENGLISH), lines[i].substring(colon + 1).trim());
            }
        }

        private int getStatus()
        {
            return _status;
        }

        private String get(String name)
        {
            return _headers.get(name.toLowerCase(Locale.ENGLISH));
        }

        private String getContent()
        {
            return _content;
        }
    }

    private static String getSessionId(SimpleResponse response, String sessionId)
    {
        String setCookie = response.get("Set-Cookie");
        if (setCookie == null || !setCookie.contains("JSESSIONID="))
            return sessionId;
        return setCookie.split("JSESSIONID=")[1].split(";")[0];
    }

    private SimpleResponse getResponse(String rawRequest) throws Exception
    {
        return new SimpleResponse(_localConnector.getResponse(rawRequest));
    }

    private SimpleResponse get(String uri, String sessionId) throws Exception
    {
        StringBuilder request = new StringBuilder();
        request.append("GET ").append(uri).append(" HTTP/1.1\r\n");
        request.append("Host: local\r\n");
        request.append("Connection: close\r\n");
        if (sessionId != null)
            request.append("Cookie: JSESSIONID=").append(sessionId).append("\r\n");
        request.append("\r\n");
        return getResponse(request.toString());
    }

    private SimpleResponse formLogin(String sessionId, String password) throws Exception
    {
        String content = "j_username=" + USER + "&j_password=" + password;
        String request = "POST /ctx/j_security_check HTTP/1.1\r\n" +
            "Host: local\r\n" +
            "Connection: close\r\n" +
            "Cookie: JSESSIONID=" + sessionId + "\r\n" +
            "Content-Type: application/x-www-form-urlencoded\r\n" +
            "Content-Length: " + content.length() + "\r\n" +
            "\r\n" +
            content;
        return getResponse(request);
    }

    private SimpleResponse formLogin(String sessionId) throws Exception
    {
        return formLogin(sessionId, PASSWORD);
    }

    @Test
    public void testPersistAuthenticationCredentialsEnabled() throws Exception
    {
        testPersistAuthenticationCredentials(true);
    }

    @Test
    public void testPersistAuthenticationCredentialsDisabled() throws Exception
    {
        testPersistAuthenticationCredentials(false);
    }

    private void testPersistAuthenticationCredentials(boolean persistAuthenticationCredentials) throws Exception
    {
        useTestAuthenticator();
        if (persistAuthenticationCredentials)
            _securityHandler.setPersistAuthenticationCredentials(true);
        _server.start();

        SimpleResponse response = get("/ctx/auth/hello", null);
        assertThat(response.getStatus(), equalTo(HttpStatus.OK_200));
        assertThat(response.get("source"), equalTo("login"));
        String sessionId = getSessionId(response, null);

        // Check session data on disk to ensure the password is only in it if configured.
        if (persistAuthenticationCredentials)
            assertThat(stopAndReadSessionAuthentication(), containsString(PASSWORD));
        else
            assertThat(stopAndReadSessionAuthentication(), not(containsString(PASSWORD)));

        // Verify that we can load it from disk again.
        _server.start();
        response = get("/ctx/auth/hello", sessionId);
        assertThat(response.getStatus(), equalTo(HttpStatus.OK_200));
        assertThat(response.get("source"), equalTo("session"));
        assertThat(response.getContent(), containsString("user=" + USER));
    }

    @Test
    public void testLegacySessionCredentialsCompatibility() throws Exception
    {
        useTestAuthenticator();
        _securityHandler.setPersistAuthenticationCredentials(true);
        _server.start();

        SimpleResponse response = get("/ctx/auth/hello", null);
        assertThat(response.getStatus(), equalTo(HttpStatus.OK_200));
        assertThat(response.get("source"), equalTo("login"));
        String sessionId = getSessionId(response, null);

        // Check session data on disk to ensure the password is in it.
        assertThat(stopAndReadSessionAuthentication(), containsString(PASSWORD));

        // Restart the server with the mode to not save credentials to verify we can still read it.
        _securityHandler.setPersistAuthenticationCredentials(false);
        _server.start();

        // Verify that we can load it from disk again.
        response = get("/ctx/auth/hello", sessionId);
        assertThat(response.getStatus(), equalTo(HttpStatus.OK_200));
        assertThat(response.get("source"), equalTo("session"));

        // The credential is no longer stored in the session data.
        assertThat(stopAndReadSessionAuthentication(), not(containsString(PASSWORD)));
    }

    @Test
    public void testEnablePersistCredentials() throws Exception
    {
        useTestAuthenticator();
        _securityHandler.setPersistAuthenticationCredentials(false);
        _server.start();

        SimpleResponse response = get("/ctx/auth/hello", null);
        assertThat(response.getStatus(), equalTo(HttpStatus.OK_200));
        assertThat(response.get("source"), equalTo("login"));
        String sessionId = getSessionId(response, null);

        // The credential is not stored in the session data.
        assertThat(stopAndReadSessionAuthentication(), not(containsString(PASSWORD)));

        // Restart the server with the setting to persist the credential.
        _securityHandler.setPersistAuthenticationCredentials(true);
        _server.start();

        response = get("/ctx/auth/hello", sessionId);
        assertThat(response.getStatus(), equalTo(HttpStatus.OK_200));
        assertThat(response.get("source"), equalTo("session"));
        assertThat(response.getContent(), containsString("user=" + USER));

        // There is no credential to persist for the restored authentication.
        assertThat(stopAndReadSessionAuthentication(), not(containsString(PASSWORD)));
    }

    @Test
    public void testFormAuthenticationCredentialsNotPersisted() throws Exception
    {
        _securityHandler.setAuthenticator(new FormAuthenticator("/login", "/error", false));
        _server.start();

        SimpleResponse response = get("/ctx/auth/info", null);
        assertThat(HttpStatus.isRedirection(response.getStatus()), is(true));
        assertThat(response.get("Location"), containsString("/ctx/login"));
        String sessionId = getSessionId(response, null);

        response = formLogin(sessionId);
        assertThat(HttpStatus.isRedirection(response.getStatus()), is(true));
        assertThat(response.get("Location"), containsString("/ctx/auth/info"));
        sessionId = getSessionId(response, sessionId);

        response = get("/ctx/auth/info", sessionId);
        assertThat(response.getStatus(), equalTo(HttpStatus.OK_200));
        assertThat(response.getContent(), containsString("user=" + USER));

        // The password submitted to the FormAuthenticator must not be written to the session store.
        assertThat(stopAndReadSessionAuthentication(), not(containsString(PASSWORD)));

        // Restart the server, the authentication is restored from the session store without credentials.
        _server.start();

        response = get("/ctx/auth/info", sessionId);
        assertThat(response.getStatus(), equalTo(HttpStatus.OK_200));
        assertThat(response.getContent(), containsString("user=" + USER));

        // The restored authentication only has the roles of the user.
        response = get("/ctx/admin/info", sessionId);
        assertThat(response.getStatus(), equalTo(HttpStatus.FORBIDDEN_403));

        assertThat(stopAndReadSessionAuthentication(), not(containsString(PASSWORD)));
    }

    @Test
    public void testFormAuthenticationEnablePersistCredentials() throws Exception
    {
        _securityHandler.setAuthenticator(new FormAuthenticator("/login", "/error", false));
        _server.start();

        SimpleResponse response = get("/ctx/auth/info", null);
        assertThat(HttpStatus.isRedirection(response.getStatus()), is(true));
        String sessionId = getSessionId(response, null);

        response = formLogin(sessionId);
        assertThat(HttpStatus.isRedirection(response.getStatus()), is(true));
        sessionId = getSessionId(response, sessionId);
        assertThat(stopAndReadSessionAuthentication(), not(containsString(PASSWORD)));

        // Restart the server with the setting to persist the credential.
        _securityHandler.setPersistAuthenticationCredentials(true);
        _server.start();

        response = get("/ctx/auth/info", sessionId);
        assertThat(response.getStatus(), equalTo(HttpStatus.OK_200));
        assertThat(response.getContent(), containsString("user=" + USER));

        response = formLogin(sessionId);
        assertThat(HttpStatus.isRedirection(response.getStatus()), is(true));
        sessionId = getSessionId(response, sessionId);

        response = get("/ctx/auth/info", sessionId);
        assertThat(response.getStatus(), equalTo(HttpStatus.OK_200));
        assertThat(response.getContent(), containsString("user=" + USER));

        // Now that persistence is enabled the re-login persists the credential.
        assertThat(stopAndReadSessionAuthentication(), containsString(PASSWORD));
    }

    @Test
    public void testFormAuthenticationUnrestorableSessionNotAuthenticated() throws Exception
    {
        _securityHandler.setAuthenticator(new FormAuthenticator("/login", "/error", false));
        _securityHandler.setPersistAuthenticationCredentials(true);
        _server.start();

        SimpleResponse response = get("/ctx/auth/info", null);
        assertThat(HttpStatus.isRedirection(response.getStatus()), is(true));
        String sessionId = getSessionId(response, null);

        response = formLogin(sessionId);
        assertThat(HttpStatus.isRedirection(response.getStatus()), is(true));
        sessionId = getSessionId(response, sessionId);
        assertThat(stopAndReadSessionAuthentication(), containsString(PASSWORD));

        // Change the password of the user, so the persisted credentials can no longer log in.
        _loginService.putUser(USER, Credential.getCredential("Chang3dPassw0rd"), new String[]{ROLE});
        _server.start();

        // The authentication could not be restored, so the user must authenticate again.
        response = get("/ctx/auth/info", sessionId);
        assertThat(HttpStatus.isRedirection(response.getStatus()), is(true));
        assertThat(response.get("Location"), containsString("/ctx/login"));

        // The user can log in again with the new password.
        response = formLogin(sessionId, "Chang3dPassw0rd");
        assertThat(HttpStatus.isRedirection(response.getStatus()), is(true));
        assertThat(response.get("Location"), containsString("/ctx/auth/info"));
        sessionId = getSessionId(response, sessionId);

        response = get("/ctx/auth/info", sessionId);
        assertThat(response.getStatus(), equalTo(HttpStatus.OK_200));
        assertThat(response.getContent(), containsString("user=" + USER));
    }
}
