package io.kestra.webserver.controllers.api;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.kestra.core.audit.AuditEvent;
import io.kestra.core.audit.AuditQuery;
import io.kestra.core.audit.AuditRepository;
import io.kestra.core.identity.IdentityRepository;
import io.kestra.core.identity.LocalRole;
import io.kestra.core.identity.LocalUser;
import io.kestra.core.identity.OidcRepository;
import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.core.serializers.JacksonMapper;
import io.kestra.core.utils.IdUtils;
import io.kestra.core.utils.Hashing;
import io.kestra.jdbc.JooqDSLContextWrapper;
import io.kestra.webserver.filter.TestAuthFilter;
import io.kestra.webserver.services.identity.IdentityService;
import io.kestra.webserver.services.BasicAuthService;
import io.kestra.webserver.services.identity.oidc.OidcTestProvider;

import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.test.support.TestPropertyProvider;
import io.micronaut.security.csrf.CsrfConfiguration;
import io.micronaut.security.csrf.generator.CsrfTokenGenerator;
import jakarta.inject.Inject;
import org.jooq.impl.DSL;

import static org.assertj.core.api.Assertions.assertThat;

@KestraTest(startWorker = false, startWorkerController = false)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class OidcControllerTest implements TestPropertyProvider {
    private static final String PASSWORD = "OidcAccountPassword1";
    private static final String PREFIX = "/oidc-test";
    private static final String BASE = "https://kestra.example" + PREFIX;
    private static final OidcTestProvider PROVIDER = new OidcTestProvider(Clock.systemUTC());
    private static final HttpClient HTTP = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
    @Inject EmbeddedServer server;
    @Inject IdentityService identity;
    @Inject IdentityRepository users;
    @Inject OidcRepository oidc;
    @Inject JooqDSLContextWrapper database;
    @Inject AuditRepository audit;
    @Inject CsrfTokenGenerator<io.micronaut.http.HttpRequest<?>> csrfGenerator;
    @Inject CsrfConfiguration csrfConfiguration;
    private LocalUser owner;
    private LocalUser member;

    @Override
    public Map<String, String> getProperties() {
        return Map.ofEntries(Map.entry("kestra.server.identity.enabled", "true"), Map.entry("kestra.server.identity.oidc.enabled", "true"),
            Map.entry("kestra.server.identity.oidc.request-timeout", "PT15S"),
            Map.entry("kestra.server.identity.oidc.base-url", BASE), Map.entry("kestra.server.identity.oidc.allow-insecure-localhost", "true"),
            Map.entry("kestra.server.identity.oidc.max-starts-per-minute", "10000"), Map.entry("kestra.server.identity.oidc.providers.company.label", "Company SSO"),
            Map.entry("kestra.server.identity.oidc.providers.company.issuer", PROVIDER.issuer().toString()),
            Map.entry("kestra.server.identity.oidc.providers.company.client-id", OidcTestProvider.CLIENT),
            Map.entry("kestra.server.identity.oidc.providers.company.client-secret", OidcTestProvider.SECRET),
            Map.entry("micronaut.server.context-path", PREFIX), Map.entry("micronaut.security.csrf.enabled", "true"));
    }

    @BeforeEach
    void setUp() {
        TestAuthFilter.ENABLED = false;
        identity.isInitialized();
        owner = users.findById(IdentityService.OWNER_ID).orElseThrow();
        member = account(LocalRole.VIEWER);
        PROVIDER.subject = "subject-" + IdUtils.create();
        PROVIDER.tokenStatus = 200;
        PROVIDER.tokenBody = null;
        PROVIDER.token = authorization -> PROVIDER.signed(PROVIDER.claims(authorization.nonce()));
    }

    @AfterEach
    void restoreAuthentication() {
        TestAuthFilter.ENABLED = true;
    }

    @AfterAll
    static void stopProvider() {
        HTTP.close();
        PROVIDER.close();
    }

    @Test
    void shouldExposeOnlyPublicProviderLabelsAndPreserveLocalOwnerLogin() throws Exception {
        var response = send("GET", "/api/v1/configs/login", null, new Browser());
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).contains("Company SSO", "company").doesNotContain(OidcTestProvider.SECRET, PROVIDER.issuer().toString(), "clientId", "clientSecret", "tokenEndpoint");
        var browser = login(owner.email(), "Kestra123");
        assertThat(send("GET", "/api/v1/identity/me", null, browser).body()).contains("local-owner");
        assertThat(send("POST", "/api/v1/identity/oidc/company/link", Map.of("currentPassword", "Kestra123"), browser).statusCode()).isEqualTo(403);
    }

    @ParameterizedTest
    @EnumSource(LocalRole.class)
    void shouldExplicitlyLinkAndThenSignInWithTheCurrentLocallyManagedPermissions(LocalRole role) throws Exception {
        LocalUser user = role == LocalRole.VIEWER ? member : account(role);
        var browser = login(user.email(), PASSWORD);
        var start = linkStart(browser, PASSWORD, "/account/identity?tab=providers#panel");
        assertThat(start.statusCode()).isEqualTo(200);
        assertThat(start.body()).doesNotContain(PASSWORD, OidcTestProvider.SECRET, "verifier");
        String oldSession = browser.cookies.get(IdentityService.SESSION_COOKIE);
        URI callback = authorize(URI.create(json(start).get("redirectUrl").toString()));
        var linked = callback(browser, callback);
        assertThat(linked.statusCode()).isEqualTo(303);
        assertThat(linked.headers().firstValue("Location")).contains(BASE + "/ui/account/identity?tab=providers&sso=linked#panel");
        browser.accept(linked);
        assertThat(browser.cookies.get(IdentityService.SESSION_COOKIE)).isNotEqualTo(oldSession);
        assertThat(send("GET", "/api/v1/identity/me", null, new Browser(Map.of(IdentityService.SESSION_COOKIE, oldSession))).statusCode()).isEqualTo(401);
        assertThat(send("GET", "/api/v1/identity/me", null, browser).body()).contains("\"role\":\"" + role.name() + "\"");
        var anonymous = new Browser();
        var loginStart = start(anonymous, "/main/flows?x=1#tab");
        URI loginCallback = authorize(location(loginStart));
        var signedIn = callback(anonymous, loginCallback);
        assertThat(signedIn.headers().firstValue("Location")).contains(BASE + "/ui/main/flows?x=1#tab");
        anonymous.accept(signedIn);
        assertThat(send("GET", "/api/v1/identity/me", null, anonymous).body()).contains(user.id()).contains("\"role\":\"" + role.name() + "\"");
        assertThat(oidc.findByUser(user.id(), 1, 25)).hasSize(1);
    }

    @Test
    void shouldIssueHostOnlySecureBrowserBindingAndSessionCookiesAndNoStoreRedirects() throws Exception {
        var browser = new Browser();
        var start = start(browser, "/");
        String cookie = String.join(";", start.headers().allValues("Set-Cookie"));
        assertThat(cookie).contains("__Host-KESTRA_OIDC=", "Secure", "HTTPOnly", "SameSite=Lax", "Path=/").doesNotContain("Domain=");
        assertThat(start.headers().firstValue("Cache-Control")).contains("no-store");
        assertThat(start.headers().firstValue("Referrer-Policy")).contains("no-referrer");
        var linkedBrowser = login(member.email(), PASSWORD);
        callback(linkedBrowser, authorize(URI.create(json(linkStart(linkedBrowser, PASSWORD, "/account/identity")).get("redirectUrl").toString())));
        var response = callback(browser, authorize(location(start)));
        String sessionCookie = response.headers().allValues("Set-Cookie").stream().filter(value -> value.startsWith(IdentityService.SESSION_COOKIE + "=")).findFirst().orElseThrow();
        assertThat(sessionCookie).contains("Secure", "HTTPOnly", "SameSite=Strict", "Path=/").doesNotContain("Domain=");
        for (String name : List.of(IdentityService.SESSION_COOKIE, BasicAuthService.BASIC_AUTH_FLAG_COOKIE_NAME, BasicAuthService.BASIC_AUTH_COOKIE_NAME)) {
            assertThat(response.headers().allValues("Set-Cookie").stream().filter(value -> value.startsWith(name + "=")).toList()).hasSize(1)
                .allSatisfy(value -> assertThat(value).contains("Secure", "SameSite=Strict", "Path=/").doesNotContain("Domain="));
        }
    }

    @Test
    void shouldNeverAutoLinkAnUnrecognizedSubjectByVerifiedEmailOrGrantProviderRoles() throws Exception {
        PROVIDER.token = authorization -> {
            var claims = PROVIDER.claims(authorization.nonce());
            claims.put("email", member.email()); claims.put("email_verified", true); claims.put("roles", List.of("ADMIN")); claims.put("namespaces", List.of("*"));
            return PROVIDER.signed(claims);
        };
        var browser = new Browser();
        var response = callback(browser, authorize(location(start(browser, "/"))));
        assertThat(response.headers().firstValue("Location")).contains(BASE + "/ui/login?sso=failed");
        assertThat(response.headers().allValues("Set-Cookie")).noneMatch(value -> value.startsWith(IdentityService.SESSION_COOKIE + "="));
        assertThat(oidc.findByUser(member.id(), 1, 25)).isEmpty();
        assertThat(users.findById(member.id()).orElseThrow().role()).isEqualTo(LocalRole.VIEWER);
    }

    @Test
    void shouldIgnoreRoleAndProfileClaimsAfterAnIdentityHasBeenExplicitlyBound() throws Exception {
        var browser = login(member.email(), PASSWORD);
        browser.accept(callback(browser, authorize(URI.create(json(linkStart(browser, PASSWORD, "/account/identity")).get("redirectUrl").toString()))));
        PROVIDER.token = authorization -> {
            var claims = PROVIDER.claims(authorization.nonce());
            claims.put("roles", List.of("ADMIN")); claims.put("namespaces", List.of("*")); claims.put("email", owner.email()); claims.put("name", "Owner");
            return PROVIDER.signed(claims);
        };
        var sso = new Browser();
        sso.accept(callback(sso, authorize(location(start(sso, "/")))));
        String me = send("GET", "/api/v1/identity/me", null, sso).body();
        assertThat(me).contains(member.id(), member.email(), "\"role\":\"VIEWER\"").doesNotContain("\"owner\":true", "\"ADMIN\"");
        assertThat(send("POST", "/api/v1/identity/users", Map.of("email", "attacker@example.com", "name", "Attacker", "password", PASSWORD), sso).statusCode()).isEqualTo(403);
    }

    @ParameterizedTest
    @ValueSource(strings = {"disabled", "password", "grants", "role", "logout"})
    void shouldInvalidatePendingLinkFlowsWhenTheInitiatingSessionLosesAuthority(String change) throws Exception {
        var browser = login(member.email(), PASSWORD);
        URI callback = authorize(URI.create(json(linkStart(browser, PASSWORD, "/account/identity")).get("redirectUrl").toString()));
        if (change.equals("logout")) assertThat(send("POST", "/api/v1/logout", Map.of(), browser).statusCode()).isEqualTo(204);
        else identity.updateUser(owner, member.id(), member.name(), change.equals("disabled"), change.equals("password") ? "ChangedPassword1" : null,
            change.equals("role") ? LocalRole.EDITOR : member.role(), change.equals("grants") ? List.of("changed.team") : member.namespaces());
        int tokenRequests = PROVIDER.tokenRequests.get();
        var response = callback(browser, callback);
        assertThat(response.headers().firstValue("Location").orElseThrow()).contains("sso=failed");
        assertThat(oidc.findByUser(member.id(), 1, 25)).isEmpty();
        assertThat(PROVIDER.tokenRequests.get()).isEqualTo(tokenRequests);
    }

    @ParameterizedTest
    @ValueSource(strings = {"wrong-state", "missing-state", "duplicate-state", "wrong-browser", "missing-browser", "wrong-provider", "duplicate-code", "both-code-error", "no-code", "cancelled"})
    void shouldRejectInvalidCallbacksWithoutIssuingASession(String attack) throws Exception {
        var browser = new Browser();
        URI callback = authorize(location(start(browser, "/main/flows")));
        String target = callback.getRawPath() + "?" + callback.getRawQuery();
        var parameters = OidcTestProvider.query(callback);
        switch (attack) {
            case "wrong-state" -> target = target.replace(parameters.get("state"), "x".repeat(43));
            case "missing-state" -> target = target.replaceAll("[&?]state=[^&]+", "");
            case "duplicate-state" -> target += "&state=" + parameters.get("state");
            case "wrong-browser" -> browser.cookies.put("__Host-KESTRA_OIDC", "b".repeat(43));
            case "missing-browser" -> browser.cookies.clear();
            case "wrong-provider" -> target = target.replace("/company/callback", "/unknown/callback");
            case "duplicate-code" -> target += "&code=duplicate";
            case "both-code-error" -> target += "&error=access_denied";
            case "no-code" -> target = target.replaceAll("[&?]code=[^&]+", "");
            case "cancelled" -> target = target.replaceAll("code=[^&]+", "error=access_denied&error_description=SecretProviderDescription1");
        }
        target = target.replace("/callback&", "/callback?");
        var response = send("GET", target, null, browser.temporaryOnly());
        assertThat(response.statusCode()).isEqualTo(303);
        assertThat(response.headers().firstValue("Location")).contains(BASE + "/ui/login?sso=failed");
        assertThat(response.headers().allValues("Set-Cookie")).noneMatch(value -> value.startsWith(IdentityService.SESSION_COOKIE + "="));
        assertThat(response.body()).doesNotContain("SecretProviderDescription1", OidcTestProvider.SECRET);
    }

    @Test
    void shouldConsumeAValidBrowserFlowOnceEvenWhenTheProviderRejectsTheCode() throws Exception {
        var browser = new Browser();
        URI callback = authorize(location(start(browser, "/")));
        PROVIDER.tokenStatus = 400;
        int before = PROVIDER.tokenRequests.get();
        assertThat(callback(browser, callback).headers().firstValue("Location").orElseThrow()).contains("sso=failed");
        PROVIDER.tokenStatus = 200;
        assertThat(callback(browser, callback).headers().firstValue("Location").orElseThrow()).contains("sso=failed");
        assertThat(PROVIDER.tokenRequests.get()).isEqualTo(before + 1);
    }

    @ParameterizedTest
    @ValueSource(strings = {"nonce", "issuer", "audience", "expired", "signature", "provider-down"})
    void shouldFailClosedOnInvalidTokensAndProviderOutages(String failure) throws Exception {
        var browser = login(member.email(), PASSWORD);
        URI callback = authorize(URI.create(json(linkStart(browser, PASSWORD, "/account/identity")).get("redirectUrl").toString()));
        if (failure.equals("provider-down")) PROVIDER.tokenStatus = 503;
        else PROVIDER.token = authorization -> {
            var claims = PROVIDER.claims(authorization.nonce());
            switch (failure) {
                case "nonce" -> claims.put("nonce", "wrong");
                case "issuer" -> claims.put("iss", "https://evil.example");
                case "audience" -> claims.put("aud", "other-client");
                case "expired" -> claims.put("exp", Clock.systemUTC().instant().minusSeconds(120).getEpochSecond());
            }
            return failure.equals("signature") ? OidcTestProvider.signed(OidcTestProvider.NEXT_KEY, new com.nimbusds.jose.JWSHeader.Builder(com.nimbusds.jose.JWSAlgorithm.RS256).keyID(OidcTestProvider.KEY.getKeyID()).build(), claims) : PROVIDER.signed(claims);
        };
        assertThat(callback(browser, callback).headers().firstValue("Location").orElseThrow()).contains("sso=failed");
        assertThat(oidc.findByUser(member.id(), 1, 25)).isEmpty();
    }

    @Test
    void shouldListOnlySafeOwnBindingsAndUnlinkWithSessionRevocationAndAuditAttribution() throws Exception {
        var browser = login(member.email(), PASSWORD);
        browser.accept(callback(browser, authorize(URI.create(json(linkStart(browser, PASSWORD, "/account/identity")).get("redirectUrl").toString()))));
        var listed = send("GET", "/api/v1/identity/oidc/identities?userId=" + owner.id() + "&page=1&size=1", null, browser);
        assertThat(listed.body()).doesNotContain(PROVIDER.subject, PROVIDER.issuer().toString(), PASSWORD, "subject", "issuer", "passwordHash");
        var binding = oidc.findByUser(member.id(), 1, 25).getFirst();
        String oldSession = browser.cookies.get(IdentityService.SESSION_COOKIE);
        var unlinked = send("POST", "/api/v1/identity/oidc/identities/" + binding.id() + "/unlink", Map.of("currentPassword", PASSWORD), browser);
        assertThat(unlinked.statusCode()).isEqualTo(200);
        assertThat(unlinked.body()).contains(member.id()).doesNotContain("passwordHash", "passwordSalt", "authVersion", PASSWORD);
        browser.accept(unlinked);
        assertThat(send("GET", "/api/v1/identity/me", null, new Browser(Map.of(IdentityService.SESSION_COOKIE, oldSession))).statusCode()).isEqualTo(401);
        assertThat(send("GET", "/api/v1/identity/me", null, browser).statusCode()).isEqualTo(200);
        assertThat(oidc.findByUser(member.id(), 1, 25)).isEmpty();
        var changes = audit.find("main", new AuditQuery(null, null, member.id(), null, AuditEvent.Category.ACCOUNT, null, null, member.id(), null), 1, 25);
        assertThat(changes).extracting(AuditEvent::action).contains(AuditEvent.Action.IDENTITY_LINK, AuditEvent.Action.IDENTITY_UNLINK);
    }

    @Test
    void shouldNotAllowAnotherAccountToUnlinkABindingEvenWithItsOwnValidPassword() throws Exception {
        var browser = login(member.email(), PASSWORD);
        browser.accept(callback(browser, authorize(URI.create(json(linkStart(browser, PASSWORD, "/account/identity")).get("redirectUrl").toString()))));
        var binding = oidc.findByUser(member.id(), 1, 25).getFirst();
        var other = account(LocalRole.EDITOR);
        var otherBrowser = login(other.email(), PASSWORD);
        assertThat(send("POST", "/api/v1/identity/oidc/identities/" + binding.id() + "/unlink", Map.of("currentPassword", PASSWORD), otherBrowser).statusCode()).isEqualTo(409);
        assertThat(oidc.findIdentity(binding.issuer(), binding.subject())).contains(binding);
    }

    @Test
    void shouldKeepTokensAndCallbackSecretsOutOfAuditHistory() throws Exception {
        var token = new AtomicReference<String>();
        PROVIDER.token = authorization -> {String value = PROVIDER.signed(PROVIDER.claims(authorization.nonce())); token.set(value); return value;};
        var browser = login(member.email(), PASSWORD);
        var start = linkStart(browser, PASSWORD, "/account/identity");
        URI authorize = URI.create(json(start).get("redirectUrl").toString());
        var parameters = OidcTestProvider.query(authorize);
        URI callback = authorize(authorize);
        var response = callback(browser, callback); browser.accept(response);
        var events = audit.find("main", new AuditQuery(null, null, member.id(), null, null, null, null, null, null), 1, 1000);
        String encoded = JacksonMapper.ofJson().writeValueAsString(events);
        assertThat(encoded).doesNotContain(PASSWORD, OidcTestProvider.SECRET, token.get(), parameters.get("nonce"), parameters.get("state"),
            OidcTestProvider.query(callback).get("code"), browser.cookies.get(IdentityService.SESSION_COOKIE), "AccessTokenMustNotBeStored1", PROVIDER.subject);
        assertThat(events).anySatisfy(event -> {
            assertThat(event.category()).isEqualTo(AuditEvent.Category.AUTHENTICATION);
            assertThat(event.action()).isEqualTo(AuditEvent.Action.LOGIN);
            assertThat(event.outcome()).isEqualTo(AuditEvent.Outcome.SUCCESS);
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {"wrong-password", "empty-password", "missing-password", "basic-only", "anonymous"})
    void shouldRequireExplicitPasswordProofAndAnActiveSessionForLinking(String mode) throws Exception {
        var browser = mode.equals("anonymous") || mode.equals("basic-only") ? new Browser() : login(member.email(), PASSWORD);
        Map<String, String> body = mode.equals("missing-password") ? Map.of() : Map.of("currentPassword", mode.equals("wrong-password") ? "WrongPassword1" : mode.equals("empty-password") ? "" : PASSWORD);
        var response = mode.equals("basic-only") ? send("POST", "/api/v1/identity/oidc/company/link", body, browser, Map.of("Authorization", "Basic " + java.util.Base64.getEncoder().encodeToString((member.email() + ":" + PASSWORD).getBytes(StandardCharsets.UTF_8)))) : send("POST", "/api/v1/identity/oidc/company/link", body, browser);
        assertThat(response.statusCode()).isBetween(400, 422);
        assertThat(oidc.findByUser(member.id(), 1, 25)).isEmpty();
    }

    @Test
    void shouldRevokeSsoSessionsAtLocalLogoutAndAccountDisablement() throws Exception {
        var browser = login(member.email(), PASSWORD);
        browser.accept(callback(browser, authorize(URI.create(json(linkStart(browser, PASSWORD, "/account/identity")).get("redirectUrl").toString()))));
        String old = browser.cookies.get(IdentityService.SESSION_COOKIE);
        assertThat(send("POST", "/api/v1/logout", Map.of(), browser).statusCode()).isEqualTo(204);
        assertThat(send("GET", "/api/v1/identity/me", null, new Browser(Map.of(IdentityService.SESSION_COOKIE, old))).statusCode()).isEqualTo(401);
        var sso = new Browser(); sso.accept(callback(sso, authorize(location(start(sso, "/")))));
        identity.updateUser(owner, member.id(), member.name(), true, null, null, null);
        assertThat(send("GET", "/api/v1/identity/me", null, sso).statusCode()).isEqualTo(401);
        var disabled = new Browser();
        assertThat(callback(disabled, authorize(location(start(disabled, "/")))).headers().firstValue("Location").orElseThrow()).contains("sso=failed");
    }

    @ParameterizedTest
    @CsvSource({"link,missing", "link,invalid", "link,mismatched", "unlink,missing", "unlink,invalid", "unlink,mismatched"})
    void shouldRequireMatchingCsrfProofForCookieAuthenticatedIdentityChanges(String operation, String proof) throws Exception {
        var browser = login(member.email(), PASSWORD);
        browser.accept(callback(browser, authorize(URI.create(json(linkStart(browser, PASSWORD, "/account/identity")).get("redirectUrl").toString()))));
        var binding = oidc.findByUser(member.id(), 1, 25).getFirst();
        String path = operation.equals("link") ? "/company/link" : "/identities/" + binding.id() + "/unlink";
        var headers = new LinkedHashMap<String, String>();
        if (!proof.equals("missing")) {
            browser.cookies.put(csrfConfiguration.getCookieName(), proof.equals("invalid") ? "invalid" : csrfToken());
            headers.put("X-CSRF-TOKEN", proof.equals("invalid") ? "invalid" : csrfToken());
        }
        var response = send("POST", "/api/v1/identity/oidc" + path, Map.of("currentPassword", PASSWORD), browser, headers, false);
        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(oidc.findByUser(member.id(), 1, 25)).containsExactly(binding);
    }

    @ParameterizedTest
    @ValueSource(strings = {"logout", "logout-login", "expiry", "password", "grants", "role", "disabled", "other-logout"})
    void shouldRecheckLinkAuthorityAfterTheProviderExchange(String change) throws Exception {
        var browser = login(member.email(), PASSWORD);
        var otherBrowser = change.equals("other-logout") ? login(member.email(), PASSWORD) : null;
        String initiatingToken = browser.cookies.get(IdentityService.SESSION_COOKIE);
        URI target = authorize(URI.create(json(linkStart(browser, PASSWORD, "/account/identity")).get("redirectUrl").toString()));
        var exchanged = new CountDownLatch(1);
        var finish = new CountDownLatch(1);
        PROVIDER.token = authorization -> {
            exchanged.countDown();
            try {
                if (!finish.await(10, TimeUnit.SECONDS)) throw new IllegalStateException("The token exchange was not released.");
            } catch (InterruptedException failure) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException(failure);
            }
            return PROVIDER.signed(PROVIDER.claims(authorization.nonce()));
        };
        try (var pool = Executors.newSingleThreadExecutor()) {
            var pending = pool.submit(() -> callback(browser, target));
            try {
                assertThat(exchanged.await(10, TimeUnit.SECONDS)).isTrue();
                switch (change) {
                    case "logout", "logout-login" -> {
                        assertThat(send("POST", "/api/v1/logout", Map.of(), browser).statusCode()).isEqualTo(204);
                        if (change.equals("logout-login")) browser.accept(send("POST", "/api/v1/login", Map.of("username", member.email(), "password", PASSWORD), browser));
                    }
                    case "other-logout" -> assertThat(send("POST", "/api/v1/logout", Map.of(), otherBrowser).statusCode()).isEqualTo(204);
                    case "expiry" -> database.transaction(config -> DSL.using(config).update(DSL.table(DSL.name("identity_sessions")))
                        .set(DSL.field(DSL.name("expires_at"), Long.class), Clock.systemUTC().millis() - 1)
                        .where(DSL.field(DSL.name("token_hash"), String.class).eq(Hashing.sha256Hex(initiatingToken))).execute());
                    default -> identity.updateUser(owner, member.id(), member.name(), change.equals("disabled"), change.equals("password") ? "ChangedPassword1" : null,
                        change.equals("role") ? LocalRole.EDITOR : member.role(), change.equals("grants") ? List.of("changed.team") : member.namespaces());
                }
                assertThat(pending.isDone()).isFalse();
            } finally {
                finish.countDown();
            }
            var response = pending.get(15, TimeUnit.SECONDS);
            if (change.equals("other-logout")) {
                assertThat(response.headers().firstValue("Location").orElseThrow()).contains("sso=linked");
                assertThat(oidc.findByUser(member.id(), 1, 25)).hasSize(1);
                browser.accept(response);
                assertThat(send("GET", "/api/v1/identity/me", null, browser).statusCode()).isEqualTo(200);
            } else {
                assertThat(response.headers().firstValue("Location").orElseThrow()).contains("sso=failed");
                assertThat(response.headers().allValues("Set-Cookie")).noneMatch(cookie -> cookie.startsWith(IdentityService.SESSION_COOKIE + "="));
                assertThat(oidc.findByUser(member.id(), 1, 25)).isEmpty();
                assertThat(users.findSessionUser(Hashing.sha256Hex(initiatingToken), Clock.systemUTC().instant())).isEmpty();
                assertThat(audit.find("main", new AuditQuery(null, null, member.id(), null, AuditEvent.Category.ACCOUNT,
                    AuditEvent.Action.IDENTITY_LINK, null, null, null), 1, 25)).isEmpty();
                if (change.equals("logout-login")) assertThat(send("GET", "/api/v1/identity/me", null, browser).statusCode()).isEqualTo(200);
            }
        }
    }

    private LocalUser account(LocalRole role) {
        String id = IdUtils.create().toLowerCase();
        return identity.createUser(owner, id + "@example.com", "OIDC member", PASSWORD, role, List.of("company.team"));
    }

    private Browser login(String email, String password) throws Exception {
        var browser = new Browser();
        var response = send("POST", "/api/v1/login", Map.of("username", email, "password", password), browser);
        assertThat(response.statusCode()).isEqualTo(204); browser.accept(response); return browser;
    }

    private HttpResponse<String> linkStart(Browser browser, String password, String from) throws Exception {
        var response = send("POST", "/api/v1/identity/oidc/company/link", Map.of("currentPassword", password, "from", from), browser);
        browser.accept(response); return response;
    }

    private HttpResponse<String> start(Browser browser, String from) throws Exception {
        var response = send("GET", "/api/v1/identity/oidc/company/login?from=" + java.net.URLEncoder.encode(from, StandardCharsets.UTF_8), null, browser);
        assertThat(response.statusCode()).isEqualTo(303); browser.accept(response); return response;
    }

    private URI authorize(URI authorization) throws Exception {
        var response = HTTP.send(HttpRequest.newBuilder(authorization).GET().build(), HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).isEqualTo(302); return location(response);
    }

    private HttpResponse<String> callback(Browser browser, URI callback) throws Exception {
        return send("GET", callback.getRawPath() + "?" + callback.getRawQuery(), null, browser.temporaryOnly());
    }

    private HttpResponse<String> send(String method, String path, Object body, Browser browser) throws Exception {
        return send(method, path, body, browser, Map.of());
    }

    private HttpResponse<String> send(String method, String path, Object body, Browser browser, Map<String, String> headers) throws Exception {
        return send(method, path, body, browser, headers, true);
    }

    private HttpResponse<String> send(String method, String path, Object body, Browser browser, Map<String, String> headers, boolean csrf) throws Exception {
        String target = path.startsWith(PREFIX + "/") ? path : PREFIX + path;
        var request = HttpRequest.newBuilder(server.getURI().resolve(target)).timeout(java.time.Duration.ofSeconds(15));
        if (csrf && method.equals("POST")) {
            String token = csrfToken();
            browser.cookies.put(csrfConfiguration.getCookieName(), token);
            request.header("X-CSRF-TOKEN", token);
        }
        if (!browser.cookies.isEmpty()) request.header("Cookie", browser.cookies.entrySet().stream().map(entry -> entry.getKey() + "=" + entry.getValue()).collect(java.util.stream.Collectors.joining("; ")));
        headers.forEach(request::header);
        request.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(JacksonMapper.ofJson().writeValueAsString(body))).header("Content-Type", "application/json");
        return HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private String csrfToken() {
        return csrfGenerator.generateCsrfToken(io.micronaut.http.HttpRequest.GET("/"));
    }

    private static URI location(HttpResponse<?> response) {
        return URI.create(response.headers().firstValue("Location").orElseThrow());
    }

    private static Map<String, Object> json(HttpResponse<String> response) throws Exception {
        return JacksonMapper.ofJson().readValue(response.body(), JacksonMapper.ofJson().getTypeFactory().constructMapType(Map.class, String.class, Object.class));
    }

    private static final class Browser {
        private final Map<String, String> cookies = new LinkedHashMap<>();
        private Browser() {}
        private Browser(Map<String, String> cookies) {this.cookies.putAll(cookies);}
        private void accept(HttpResponse<?> response) {
            for (String cookie : response.headers().allValues("Set-Cookie")) {
                String[] pair = cookie.split(";", 2)[0].split("=", 2);
                if (pair.length == 2 && !pair[1].isEmpty()) cookies.put(pair[0], pair[1]);
                else cookies.remove(pair[0]);
            }
        }
        private Browser temporaryOnly() {
            var browser = new Browser();
            if (cookies.containsKey("__Host-KESTRA_OIDC")) browser.cookies.put("__Host-KESTRA_OIDC", cookies.get("__Host-KESTRA_OIDC"));
            return browser;
        }
    }
}
