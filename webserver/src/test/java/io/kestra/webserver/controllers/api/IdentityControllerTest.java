package io.kestra.webserver.controllers.api;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import io.kestra.core.events.Actor;
import io.kestra.core.events.CrudEvent;
import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.core.identity.IdentityRepository;
import io.kestra.core.identity.LocalSession;
import io.kestra.core.utils.Hashing;
import io.kestra.core.utils.IdUtils;
import io.kestra.webserver.controllers.api.IdentityController.ApiUser;
import io.kestra.webserver.filter.TestAuthFilter;
import io.kestra.webserver.services.BasicAuthService;
import io.kestra.webserver.services.identity.IdentityService;

import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.reactor.http.client.ReactorHttpClient;
import io.micronaut.scheduling.TaskExecutors;
import io.micronaut.scheduling.annotation.ExecuteOn;
import jakarta.inject.Inject;

import static io.micronaut.http.HttpRequest.GET;
import static io.micronaut.http.HttpRequest.POST;
import static io.micronaut.http.HttpRequest.PUT;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatObject;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@KestraTest(startWorker = false, startWorkerController = false)
@Property(name = "kestra.server.identity.enabled", value = "true")
@Property(name = "micronaut.security.csrf.enabled", value = "false")
@Property(name = "spec.name", value = "IdentityControllerTest")
class IdentityControllerTest {
    private static final String PASSWORD = "MemberPassword1";

    @Inject
    @Client("/")
    ReactorHttpClient client;

    @Inject
    BasicAuthService.BasicAuthConfiguration basicAuth;

    @Inject
    IdentityRepository repository;

    @BeforeEach
    void disableAutomaticAuth() {
        TestAuthFilter.ENABLED = false;
    }

    @AfterEach
    void restoreAutomaticAuth() {
        TestAuthFilter.ENABLED = true;
    }

    @Test
    void shouldMigrateTheExistingAccountAndIssueAnOpaqueRevocableSession() {
        HttpResponse<?> login = login(basicAuth.getUsername(), basicAuth.getPassword());
        Cookie cookie = session(login);
        assertThat(cookie.getValue()).hasSize(43).doesNotContain(basicAuth.getPassword());
        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.getMaxAge()).isPositive();

        ApiUser me = client.toBlocking().retrieve(GET("/api/v1/identity/me").cookie(cookie), ApiUser.class);
        assertThat(me.owner()).isTrue();
        assertThat(me.id()).isEqualTo(IdentityService.OWNER_ID);

        String body = client.toBlocking().retrieve(GET("/api/v1/identity/me").cookie(cookie));
        assertThat(body).doesNotContain("password", "authVersion", "salt");
        client.toBlocking().exchange(POST("/api/v1/logout", Map.of()).cookie(cookie));
        assertStatus(GET("/api/v1/identity/me").cookie(cookie), HttpStatus.UNAUTHORIZED);
    }

    @Test
    void shouldRestrictAccountAdministrationToTheOwner() {
        ApiUser user = createUser();
        Cookie cookie = session(login(user.email(), PASSWORD));
        assertStatus(GET("/api/v1/identity/users").cookie(cookie), HttpStatus.FORBIDDEN);
        assertStatus(POST("/api/v1/identity/users", Map.of("email", "new@example.com", "name", "New", "password", PASSWORD)).cookie(cookie), HttpStatus.FORBIDDEN);
        assertStatus(PUT("/api/v1/identity/users/" + user.id(), Map.of("name", "Changed", "disabled", false)).cookie(cookie), HttpStatus.FORBIDDEN);
        assertStatus(PUT("/api/v1/identity/users/" + IdentityService.OWNER_ID, Map.of("name", "Owner", "disabled", true))
            .basicAuth(basicAuth.getUsername(), basicAuth.getPassword()), HttpStatus.FORBIDDEN);
    }

    @Test
    void shouldInvalidateAllPreviousSessionsWhenAPasswordChanges() {
        ApiUser user = createUser();
        Cookie first = session(login(user.email(), PASSWORD));
        Cookie second = session(login(user.email(), PASSWORD));
        assertStatus(POST("/api/v1/identity/password", Map.of("currentPassword", "wrong", "password", "ChangedPassword2")).cookie(first), HttpStatus.FORBIDDEN);

        HttpResponse<?> changed = client.toBlocking().exchange(POST("/api/v1/identity/password",
            Map.of("currentPassword", PASSWORD, "password", "ChangedPassword2")).cookie(first));
        assertStatus(GET("/api/v1/identity/me").cookie(first), HttpStatus.UNAUTHORIZED);
        assertStatus(GET("/api/v1/identity/me").cookie(second), HttpStatus.UNAUTHORIZED);
        assertThat(client.toBlocking().retrieve(GET("/api/v1/identity/me").cookie(session(changed)), ApiUser.class).id()).isEqualTo(user.id());
        assertStatus(POST("/api/v1/login", Map.of("username", user.email(), "password", PASSWORD)), HttpStatus.UNAUTHORIZED);
        assertThatObject(login(user.email(), "ChangedPassword2").getStatus()).isEqualTo(HttpStatus.NO_CONTENT);
    }

    @Test
    void shouldNotRestoreOldSessionsWhenAnAccountIsEnabledAgain() {
        ApiUser user = createUser();
        Cookie cookie = session(login(user.email(), PASSWORD));
        update(user, true);
        assertStatus(GET("/api/v1/identity/me").cookie(cookie), HttpStatus.UNAUTHORIZED);
        assertStatus(POST("/api/v1/login", Map.of("username", user.email(), "password", PASSWORD)), HttpStatus.UNAUTHORIZED);
        update(user, false);
        assertStatus(GET("/api/v1/identity/me").cookie(cookie), HttpStatus.UNAUTHORIZED);
        assertThatObject(login(user.email(), PASSWORD).getStatus()).isEqualTo(HttpStatus.NO_CONTENT);
    }

    @Test
    void shouldIgnoreLegacyCookiesAndNeverFallBackFromInvalidExplicitCredentials() {
        ApiUser user = createUser();
        Cookie cookie = session(login(user.email(), PASSWORD));
        assertStatus(GET("/api/v1/identity/me").cookie(Cookie.of(BasicAuthService.BASIC_AUTH_COOKIE_NAME,
            BasicAuthService.encodeToken(basicAuth.getUsername(), basicAuth.getPassword()))), HttpStatus.UNAUTHORIZED);
        assertStatus(GET("/api/v1/identity/me").cookie(cookie).bearerAuth("invalid"), HttpStatus.UNAUTHORIZED);
        assertThat(client.toBlocking().retrieve(GET("/api/v1/identity/me").bearerAuth(cookie.getValue()), ApiUser.class).id()).isEqualTo(user.id());
    }

    @Test
    void shouldAttributeEventsToTheAuthenticatedUserAcrossTheIoExecutor() {
        ApiUser user = createUser();
        Cookie cookie = session(login(user.email(), PASSWORD));
        Actor actor = client.toBlocking().retrieve(GET("/api/v1/identity-test/actor").cookie(cookie), Actor.class);
        assertThat(actor.userId()).isEqualTo(user.id());
    }

    @ParameterizedTest(name = "anonymous request {0} {1}")
    @MethodSource("protectedRequests")
    void shouldRequireAuthenticationOnEveryIdentityEndpoint(String method, String path, Map<String, Object> body) {
        HttpRequest<?> request = switch (method) {
            case "GET" -> GET(path);
            case "PUT" -> PUT(path, body);
            default -> POST(path, body);
        };
        assertStatus(request, HttpStatus.UNAUTHORIZED);
    }

    @ParameterizedTest(name = "invalid authorization case {index}")
    @MethodSource("invalidAuthorizationHeaders")
    void shouldRejectMalformedHeadersEvenWhenAValidSessionCookieIsPresent(String header) {
        ApiUser user = createUser();
        Cookie cookie = session(login(user.email(), PASSWORD));
        assertStatus(GET("/api/v1/identity/me").cookie(cookie).header("Authorization", header), HttpStatus.UNAUTHORIZED);
        assertThat(client.toBlocking().retrieve(GET("/api/v1/identity/me").cookie(cookie), ApiUser.class).id()).isEqualTo(user.id());
    }

    @ParameterizedTest(name = "invalid account input {0}, case {index}")
    @MethodSource("invalidAccountInputs")
    void shouldValidateAccountInputsThroughTheApi(String field, String value) {
        Map<String, Object> body = new HashMap<>(Map.of("email", IdUtils.create().toLowerCase() + "@example.com", "name", "Member", "password", PASSWORD));
        body.put(field, value);
        assertStatus(POST("/api/v1/identity/users", body).basicAuth(basicAuth.getUsername(), basicAuth.getPassword()), 422);
    }

    @Test
    void shouldRejectDuplicateEmailAfterNormalizingCaseWithoutChangingTheOriginalAccount() {
        ApiUser user = createUser();
        assertStatus(POST("/api/v1/identity/users", Map.of("email", user.email().toUpperCase(), "name", "Replacement", "password", "ReplacementPassword2"))
            .basicAuth(basicAuth.getUsername(), basicAuth.getPassword()), HttpStatus.CONFLICT);
        ApiUser original = client.toBlocking().retrieve(GET("/api/v1/identity/me").cookie(session(login(user.email(), PASSWORD))), ApiUser.class);
        assertThat(original.id()).isEqualTo(user.id());
        assertThat(original.name()).isEqualTo("Member");
    }

    @Test
    void shouldNeverGrantOwnershipOrAcceptCallerSuppliedIdsWhenCreatingAccounts() {
        String email = IdUtils.create().toLowerCase() + "@example.com";
        ApiUser user = client.toBlocking().retrieve(POST("/api/v1/identity/users", Map.of(
            "id", IdentityService.OWNER_ID, "owner", true, "disabled", true, "email", email, "name", "Member", "password", PASSWORD))
            .basicAuth(basicAuth.getUsername(), basicAuth.getPassword()), ApiUser.class);
        assertThat(user.id()).isNotEqualTo(IdentityService.OWNER_ID);
        assertThat(user.owner()).isFalse();
        assertThat(user.disabled()).isFalse();
        assertStatus(GET("/api/v1/identity/users").cookie(session(login(email, PASSWORD))), HttpStatus.FORBIDDEN);
    }

    @Test
    void shouldResetOnlyTheSelectedAccountsPasswordAndRevokeAllItsSessions() {
        ApiUser user = createUser();
        ApiUser other = createUser();
        Cookie first = session(login(user.email(), PASSWORD));
        Cookie second = session(login(user.email(), PASSWORD));
        Cookie otherSession = session(login(other.email(), PASSWORD));
        client.toBlocking().exchange(PUT("/api/v1/identity/users/" + user.id(), Map.of("name", user.name(), "disabled", false, "password", "ResetPassword2"))
            .basicAuth(basicAuth.getUsername(), basicAuth.getPassword()));
        assertStatus(GET("/api/v1/identity/me").cookie(first), HttpStatus.UNAUTHORIZED);
        assertStatus(GET("/api/v1/identity/me").bearerAuth(second.getValue()), HttpStatus.UNAUTHORIZED);
        assertStatus(GET("/api/v1/identity/me").basicAuth(user.email(), PASSWORD), HttpStatus.UNAUTHORIZED);
        assertThat(client.toBlocking().retrieve(GET("/api/v1/identity/me").cookie(session(login(user.email(), "ResetPassword2"))), ApiUser.class).id()).isEqualTo(user.id());
        assertThat(client.toBlocking().retrieve(GET("/api/v1/identity/me").cookie(otherSession), ApiUser.class).id()).isEqualTo(other.id());
    }

    @Test
    void shouldPreserveThePasswordButInvalidateSessionsWhenAnAccountIsRenamed() {
        ApiUser user = createUser();
        Cookie previous = session(login(user.email(), PASSWORD));
        ApiUser changed = client.toBlocking().retrieve(PUT("/api/v1/identity/users/" + user.id(), Map.of("name", "Renamed", "disabled", false))
            .basicAuth(basicAuth.getUsername(), basicAuth.getPassword()), ApiUser.class);
        assertThat(changed.name()).isEqualTo("Renamed");
        assertStatus(GET("/api/v1/identity/me").cookie(previous), HttpStatus.UNAUTHORIZED);
        assertThat(client.toBlocking().retrieve(GET("/api/v1/identity/me").cookie(session(login(user.email(), PASSWORD))), ApiUser.class).name()).isEqualTo("Renamed");
    }

    @Test
    void shouldRejectAnUpdateWithoutAnExplicitDisabledFlagInsteadOfReenablingTheAccount() {
        ApiUser user = createUser();
        update(user, true);
        assertStatus(PUT("/api/v1/identity/users/" + user.id(), Map.of("name", "Renamed"))
            .basicAuth(basicAuth.getUsername(), basicAuth.getPassword()), 422);
        assertStatus(POST("/api/v1/login", Map.of("username", user.email(), "password", PASSWORD)), HttpStatus.UNAUTHORIZED);
    }

    @Test
    void shouldRotateTheExistingBrowserSessionWhenLoggingInAgain() {
        ApiUser user = createUser();
        Cookie previous = session(login(user.email(), PASSWORD));
        var response = client.toBlocking().exchange(POST("/api/v1/login", Map.of("username", user.email(), "password", PASSWORD)).cookie(previous));
        Cookie replacement = session(response);
        assertThat(replacement.getValue()).isNotEqualTo(previous.getValue());
        assertStatus(GET("/api/v1/identity/me").cookie(previous), HttpStatus.UNAUTHORIZED);
        assertThat(client.toBlocking().retrieve(GET("/api/v1/identity/me").cookie(replacement), ApiUser.class).id()).isEqualTo(user.id());
        assertThat(response.getCookies().findCookie(BasicAuthService.BASIC_AUTH_COOKIE_NAME).orElseThrow().getMaxAge()).isZero();
    }

    @Test
    void shouldRevokeBearerSessionsIndependentlyAndAllowRepeatedLogout() {
        ApiUser user = createUser();
        Cookie first = session(login(user.email(), PASSWORD));
        Cookie other = session(login(user.email(), PASSWORD));
        var logout = client.toBlocking().exchange(POST("/api/v1/logout", Map.of()).bearerAuth(first.getValue()));
        assertThat(logout.getCookies().findCookie(IdentityService.SESSION_COOKIE).orElseThrow().getMaxAge()).isZero();
        assertThat(logout.getCookies().findCookie(BasicAuthService.BASIC_AUTH_FLAG_COOKIE_NAME).orElseThrow().getMaxAge()).isZero();
        assertStatus(GET("/api/v1/identity/me").bearerAuth(first.getValue()), HttpStatus.UNAUTHORIZED);
        assertThat(client.toBlocking().retrieve(GET("/api/v1/identity/me").cookie(other), ApiUser.class).id()).isEqualTo(user.id());
        assertThat(client.toBlocking().exchange(POST("/api/v1/logout", Map.of()).bearerAuth(first.getValue())).code()).isEqualTo(204);
        assertThat(client.toBlocking().exchange(POST("/api/v1/logout", Map.of())).code()).isEqualTo(204);
    }

    @Test
    void shouldRejectExpiredSessionsAndStillAllowTheirCookiesToBeCleared() {
        ApiUser user = createUser();
        var stored = repository.findById(user.id()).orElseThrow();
        String token = (IdUtils.create() + IdUtils.create()).substring(0, 43);
        repository.createSession(new LocalSession(Hashing.sha256Hex(token), user.id(), stored.authVersion(), Instant.now().minusSeconds(60)));
        Cookie expired = Cookie.of(IdentityService.SESSION_COOKIE, token);
        assertStatus(GET("/api/v1/identity/me").cookie(expired), HttpStatus.UNAUTHORIZED);
        assertStatus(GET("/api/v1/identity/me").bearerAuth(token), HttpStatus.UNAUTHORIZED);
        assertThat(client.toBlocking().exchange(POST("/api/v1/logout", Map.of()).cookie(expired)).code()).isEqualTo(204);
    }

    @Test
    void shouldSupportUtf8PasswordsContainingColonsInBasicAuthorization() {
        String email = IdUtils.create().toLowerCase() + "@example.com";
        String password = "Utf8:Password1-é";
        ApiUser user = client.toBlocking().retrieve(POST("/api/v1/identity/users", Map.of("email", email, "name", "Member", "password", password))
            .basicAuth(basicAuth.getUsername(), basicAuth.getPassword()), ApiUser.class);
        String authorization = "Basic " + Base64.getEncoder().encodeToString((email.toUpperCase() + ":" + password).getBytes(StandardCharsets.UTF_8));
        assertThat(client.toBlocking().retrieve(GET("/api/v1/identity/me").header("Authorization", authorization), ApiUser.class).id()).isEqualTo(user.id());
    }

    @Test
    void shouldReturnPagedAccountMetadataWithoutCredentialMaterial() {
        createUser();
        Map<?, ?> page = client.toBlocking().retrieve(GET("/api/v1/identity/users?page=1&size=1")
            .basicAuth(basicAuth.getUsername(), basicAuth.getPassword()), Map.class);
        assertThat((List<?>) page.get("results")).hasSize(1);
        assertThat(((Number) page.get("total")).longValue()).isPositive();
        assertThat(page.toString()).doesNotContain("passwordHash", "passwordSalt", "authVersion");
        assertStatus(GET("/api/v1/identity/users?page=0&size=1").basicAuth(basicAuth.getUsername(), basicAuth.getPassword()), 422);
        assertStatus(GET("/api/v1/identity/users?page=1&size=0").basicAuth(basicAuth.getUsername(), basicAuth.getPassword()), 422);
    }

    @Test
    void shouldReturnTooManyRequestsAfterRepeatedFailedLoginsWithoutBlockingOtherAccounts() {
        String email = IdUtils.create().toLowerCase() + "@example.com";
        for (int i = 0; i < 10; i++) {
            assertStatus(POST("/api/v1/login", Map.of("username", email, "password", "wrong")), HttpStatus.UNAUTHORIZED);
        }
        assertStatus(POST("/api/v1/login", Map.of("username", email, "password", "wrong")), HttpStatus.TOO_MANY_REQUESTS);
        assertThat(login(basicAuth.getUsername(), basicAuth.getPassword()).code()).isEqualTo(204);
    }

    @Test
    void shouldCheckAdministrationPermissionBeforeRevealingWhetherAnAccountExists() {
        ApiUser member = createUser();
        var change = Map.of("name", "Unknown", "disabled", false);
        assertStatus(PUT("/api/v1/identity/users/does-not-exist", change).cookie(session(login(member.email(), PASSWORD))), HttpStatus.FORBIDDEN);
        assertStatus(PUT("/api/v1/identity/users/does-not-exist", change).basicAuth(basicAuth.getUsername(), basicAuth.getPassword()), HttpStatus.NOT_FOUND);
    }

    private static Stream<Arguments> protectedRequests() {
        return Stream.of(
            Arguments.of("GET", "/api/v1/identity/me", Map.of()),
            Arguments.of("GET", "/api/v1/identity/users", Map.of()),
            Arguments.of("POST", "/api/v1/identity/users", Map.of("email", "new@example.com", "name", "New", "password", PASSWORD)),
            Arguments.of("PUT", "/api/v1/identity/users/unknown", Map.of("name", "New", "disabled", false)),
            Arguments.of("POST", "/api/v1/identity/password", Map.of("currentPassword", PASSWORD, "password", "ChangedPassword2"))
        );
    }

    private static Stream<String> invalidAuthorizationHeaders() {
        return Stream.of("Basic invalid-base64!", "Basic " + Base64.getEncoder().encodeToString("no-separator".getBytes(StandardCharsets.UTF_8)),
            "Bearer invalid", "Bearer " + "x".repeat(43), "Digest unsupported", "Basic " + "x".repeat(2049));
    }

    private static Stream<Arguments> invalidAccountInputs() {
        return Stream.of(Arguments.of("name", null), Arguments.of("name", " "), Arguments.of("name", "x".repeat(257)),
            Arguments.of("email", "invalid-email"), Arguments.of("email", null), Arguments.of("email", "x".repeat(257) + "@example.com"),
            Arguments.of("password", "Aa12345"), Arguments.of("password", "Password"), Arguments.of("password", null), Arguments.of("password", "Aa1" + "x".repeat(254)));
    }

    private ApiUser createUser() {
        String email = IdUtils.create().toLowerCase() + "@example.com";
        return client.toBlocking().retrieve(POST("/api/v1/identity/users", Map.of("email", email, "name", "Member", "password", PASSWORD))
            .basicAuth(basicAuth.getUsername(), basicAuth.getPassword()), ApiUser.class);
    }

    private void update(ApiUser user, boolean disabled) {
        client.toBlocking().exchange(PUT("/api/v1/identity/users/" + user.id(), Map.of("name", user.name(), "disabled", disabled))
            .basicAuth(basicAuth.getUsername(), basicAuth.getPassword()));
    }

    private HttpResponse<?> login(String email, String password) {
        return client.toBlocking().exchange(POST("/api/v1/login", Map.of("username", email, "password", password)));
    }

    private static Cookie session(HttpResponse<?> response) {
        return response.getCookies().findCookie(IdentityService.SESSION_COOKIE).orElseThrow();
    }

    private void assertStatus(HttpRequest<?> request, HttpStatus status) {
        assertStatus(request, status.getCode());
    }

    private void assertStatus(HttpRequest<?> request, int status) {
        assertThatThrownBy(() -> client.toBlocking().exchange(request)).isInstanceOfSatisfying(HttpClientResponseException.class,
            error -> assertThat(error.getStatus().getCode()).isEqualTo(status));
    }
}

@Controller("/api/v1/identity-test")
@Requires(property = "spec.name", value = "IdentityControllerTest")
class IdentityEventTestController {
    @Get("/actor")
    @ExecuteOn(TaskExecutors.IO)
    @io.kestra.webserver.services.identity.IdentityPermission(io.kestra.webserver.services.identity.IdentityPermission.Scope.QUERY)
    Actor actor() {
        return CrudEvent.create("test").getActor();
    }
}
