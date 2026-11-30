package io.kestra.webserver.controllers.api;

import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import io.kestra.core.identity.IdentityRepository;
import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.core.mcp.models.McpServer;
import io.kestra.core.mcp.repositories.McpServerRepositoryInterface;
import io.kestra.core.tenant.TenantService;
import io.kestra.core.utils.IdUtils;
import io.kestra.webserver.controllers.api.IdentityController.ApiUser;
import io.kestra.webserver.filter.TestAuthFilter;
import io.kestra.webserver.services.BasicAuthCredentials;
import io.kestra.webserver.services.BasicAuthService;
import io.kestra.webserver.services.identity.IdentityService;

import io.micronaut.context.annotation.Property;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.MediaType;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.reactor.http.client.ReactorHttpClient;
import io.micronaut.security.csrf.CsrfConfiguration;
import io.micronaut.security.csrf.generator.CsrfTokenGenerator;
import io.modelcontextprotocol.spec.ProtocolVersions;
import io.modelcontextprotocol.spec.HttpHeaders;
import jakarta.inject.Inject;

import static io.micronaut.http.HttpRequest.GET;
import static io.micronaut.http.HttpRequest.DELETE;
import static io.micronaut.http.HttpRequest.POST;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@KestraTest(startWorker = false, startWorkerController = false)
@Property(name = "kestra.server.identity.enabled", value = "true")
@Property(name = "micronaut.security.csrf.enabled", value = "true")
class IdentitySecurityIntegrationTest {
    private static final String PASSWORD = "MemberPassword1";

    @Inject @Client("/")
    ReactorHttpClient client;
    @Inject
    BasicAuthService.BasicAuthConfiguration basicAuth;
    @Inject
    BasicAuthService legacy;
    @Inject
    IdentityRepository users;
    @Inject
    McpServerRepositoryInterface servers;
    @Inject
    CsrfTokenGenerator<HttpRequest<?>> csrfGenerator;
    @Inject
    CsrfConfiguration csrfConfiguration;

    @BeforeEach
    void disableAutomaticAuth() {
        TestAuthFilter.ENABLED = false;
    }

    @AfterEach
    void restoreAutomaticAuth() {
        TestAuthFilter.ENABLED = true;
    }

    @ParameterizedTest
    @ValueSource(strings = {"missing", "invalid", "mismatched"})
    void shouldRejectCookieAuthenticatedMutationsWithoutAValidMatchingCsrfToken(String tokenKind) {
        Cookie owner = login(basicAuth.getUsername(), basicAuth.getPassword());
        String email = email();
        var request = POST("/api/v1/identity/users", account(email)).cookie(owner);
        if ("invalid".equals(tokenKind)) {
            request.cookie(Cookie.of(csrfConfiguration.getCookieName(), "invalid")).header("X-CSRF-TOKEN", "invalid");
        } else if ("mismatched".equals(tokenKind)) {
            request.cookie(Cookie.of(csrfConfiguration.getCookieName(), csrfGenerator.generateCsrfToken(GET("/"))))
                .header("X-CSRF-TOKEN", csrfGenerator.generateCsrfToken(GET("/")));
        }
        assertStatus(request, 403);
        assertThat(users.findByEmail(email)).isEmpty();
    }

    @Test
    void shouldAllowCookieAuthenticatedMutationsWithAValidCsrfToken() {
        Cookie owner = login(basicAuth.getUsername(), basicAuth.getPassword());
        String email = email();
        var response = client.toBlocking().exchange(csrf(POST("/api/v1/identity/users", account(email)).cookie(owner)), ApiUser.class);
        assertThat(response.code()).isEqualTo(201);
        assertThat(response.body().email()).isEqualTo(email);
        assertThat(response.body().owner()).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"basic", "bearer"})
    void shouldAllowApiClientsWithoutAmbientCookiesToUseTheirCredentials(String method) {
        var request = POST("/api/v1/identity/users", account(email()));
        if ("basic".equals(method)) {
            request.basicAuth(basicAuth.getUsername(), basicAuth.getPassword());
        } else {
            request.bearerAuth(login(basicAuth.getUsername(), basicAuth.getPassword()).getValue());
        }
        assertThat(client.toBlocking().exchange(request).code()).isEqualTo(201);
    }

    @Test
    void shouldKeepAccountAdministrationForbiddenForMembersEvenWithValidCsrf() {
        ApiUser member = createMember();
        Cookie cookie = login(member.email(), PASSWORD);
        String email = email();
        assertStatus(csrf(POST("/api/v1/identity/users", account(email)).cookie(cookie)), 403);
        assertThat(users.findByEmail(email)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"cookie", "bearer"})
    void shouldAuthenticateMembersOnPrivateMcpAndRejectTheirRevokedSessions(String method) {
        ApiUser member = createMember();
        Cookie session = login(member.email(), PASSWORD);
        String server = createServer(McpServer.ServerType.PRIVATE);
        var request = mcp(server);
        if ("cookie".equals(method)) {
            csrf(request.cookie(session));
        } else {
            request.bearerAuth(session.getValue());
        }
        assertThat(client.toBlocking().exchange(request, Map.class).code()).isEqualTo(200);
        client.toBlocking().exchange(POST("/api/v1/logout", Map.of()).bearerAuth(session.getValue()));
        assertStatus(mcp(server).bearerAuth(session.getValue()), 401);
    }

    @ParameterizedTest
    @ValueSource(strings = {"cookie", "bearer"})
    void shouldKeepPrivateMcpSessionsBoundToTheirAccount(String method) {
        ApiUser first = createMember();
        ApiUser second = createMember();
        Cookie firstLogin = login(first.email(), PASSWORD);
        Cookie secondLogin = login(second.email(), PASSWORD);
        String server = createServer(McpServer.ServerType.PRIVATE);
        var initialized = client.toBlocking().exchange(authenticated(mcp(server), firstLogin, method), Map.class);
        String sessionId = initialized.getHeaders().get(HttpHeaders.MCP_SESSION_ID);
        assertThat(sessionId).isNotBlank();
        assertStatus(authenticated(ping(server, sessionId), secondLogin, method), 404);
        assertStatus(authenticated(deleteSession(server, sessionId), secondLogin, method), 404);
        assertThat(client.toBlocking().exchange(authenticated(ping(server, sessionId), firstLogin, method), Map.class).code()).isEqualTo(200);
        assertThat(client.toBlocking().exchange(authenticated(deleteSession(server, sessionId), firstLogin, method)).code()).isEqualTo(200);
    }

    @Test
    void shouldAllowTheSameAccountToReconnectToItsMcpSessionAfterANewLogin() {
        ApiUser member = createMember();
        Cookie previous = login(member.email(), PASSWORD);
        String server = createServer(McpServer.ServerType.PRIVATE);
        var initialized = client.toBlocking().exchange(mcp(server).bearerAuth(previous.getValue()), Map.class);
        String sessionId = initialized.getHeaders().get(HttpHeaders.MCP_SESSION_ID);
        assertThat(sessionId).isNotBlank();
        Cookie current = login(member.email(), PASSWORD);
        client.toBlocking().exchange(POST("/api/v1/logout", Map.of()).bearerAuth(previous.getValue()));
        assertStatus(ping(server, sessionId).bearerAuth(previous.getValue()), 401);
        assertThat(client.toBlocking().exchange(ping(server, sessionId).bearerAuth(current.getValue()), Map.class).code()).isEqualTo(200);
        client.toBlocking().exchange(deleteSession(server, sessionId).bearerAuth(current.getValue()));
    }

    @Test
    void shouldNeverAcceptTheLegacyCredentialCookieForPrivateMcp() {
        login(basicAuth.getUsername(), basicAuth.getPassword());
        String server = createServer(McpServer.ServerType.PRIVATE);
        Cookie legacyCookie = Cookie.of(BasicAuthService.BASIC_AUTH_COOKIE_NAME, BasicAuthService.encodeToken(basicAuth.getUsername(), basicAuth.getPassword()));
        assertStatus(csrf(mcp(server).cookie(legacyCookie)), 401);
    }

    @Test
    void shouldNeverFallBackToChangedLegacyCredentialsOnPrivateMcp() {
        ApiUser member = createMember();
        Cookie session = login(member.email(), PASSWORD);
        String server = createServer(McpServer.ServerType.PRIVATE);
        try {
            legacy.save(new BasicAuthCredentials(null, "legacy-bypass@example.com", "LegacyBypassPassword1"));
            assertStatus(mcp(server).basicAuth("legacy-bypass@example.com", "LegacyBypassPassword1"), 401);
            assertThat(client.toBlocking().exchange(mcp(server).bearerAuth(session.getValue()), Map.class).code()).isEqualTo(200);
        } finally {
            legacy.save(new BasicAuthCredentials(null, basicAuth.getUsername(), basicAuth.getPassword()));
        }
    }

    @Test
    void shouldPreserveAnonymousAccessToPublicMcpServers() {
        assertThat(client.toBlocking().exchange(mcp(createServer(McpServer.ServerType.PUBLIC)), Map.class).code()).isEqualTo(200);
    }

    private Cookie login(String email, String password) {
        return client.toBlocking().exchange(POST("/api/v1/login", Map.of("username", email, "password", password)))
            .getCookies().findCookie(IdentityService.SESSION_COOKIE).orElseThrow();
    }

    private ApiUser createMember() {
        return client.toBlocking().retrieve(POST("/api/v1/identity/users", account(email()))
            .basicAuth(basicAuth.getUsername(), basicAuth.getPassword()), ApiUser.class);
    }

    private String createServer(McpServer.ServerType type) {
        return servers.save(null, new McpServer(TenantService.MAIN_TENANT, IdUtils.create(), "Identity test", null, type,
            McpServer.AuthType.BASIC, null, null, false, false, false, null, null)).id();
    }

    private MutableHttpRequest<?> mcp(String server) {
        return POST("/api/v1/main/mcp/" + server, Map.of("jsonrpc", "2.0", "id", 1, "method", "initialize", "params", Map.of(
            "protocolVersion", ProtocolVersions.MCP_2025_03_26, "capabilities", Map.of(), "clientInfo", Map.of("name", "identity-test", "version", "1.0.0"))))
            .contentType(MediaType.APPLICATION_JSON).accept(MediaType.TEXT_EVENT_STREAM_TYPE, MediaType.APPLICATION_JSON_TYPE);
    }

    private <T> MutableHttpRequest<T> csrf(MutableHttpRequest<T> request) {
        String token = csrfGenerator.generateCsrfToken(GET("/"));
        return request.cookie(Cookie.of(csrfConfiguration.getCookieName(), token)).header("X-CSRF-TOKEN", token);
    }

    private <T> MutableHttpRequest<T> authenticated(MutableHttpRequest<T> request, Cookie cookie, String method) {
        return "cookie".equals(method) ? csrf(request.cookie(cookie)) : request.bearerAuth(cookie.getValue());
    }

    private MutableHttpRequest<?> ping(String server, String session) {
        return POST("/api/v1/main/mcp/" + server, Map.of("jsonrpc", "2.0", "id", 2, "method", "ping"))
            .header(HttpHeaders.MCP_SESSION_ID, session).contentType(MediaType.APPLICATION_JSON)
            .accept(MediaType.TEXT_EVENT_STREAM_TYPE, MediaType.APPLICATION_JSON_TYPE);
    }

    private MutableHttpRequest<?> deleteSession(String server, String session) {
        return DELETE("/api/v1/main/mcp/" + server).header(HttpHeaders.MCP_SESSION_ID, session)
            .accept(MediaType.TEXT_EVENT_STREAM_TYPE, MediaType.APPLICATION_JSON_TYPE);
    }

    private static Map<String, String> account(String email) {
        return Map.of("email", email, "name", "Member", "password", PASSWORD);
    }

    private static String email() {
        return IdUtils.create().toLowerCase() + "@example.com";
    }

    private void assertStatus(HttpRequest<?> request, int status) {
        assertThatThrownBy(() -> client.toBlocking().exchange(request)).isInstanceOfSatisfying(HttpClientResponseException.class,
            error -> assertThat(error.getStatus().getCode()).isEqualTo(status));
    }
}
