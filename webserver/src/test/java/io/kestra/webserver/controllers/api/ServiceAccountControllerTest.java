package io.kestra.webserver.controllers.api;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import io.kestra.core.audit.*;
import io.kestra.core.identity.*;
import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.core.models.executions.Execution;
import io.kestra.core.models.flows.State;
import io.kestra.core.repositories.ExecutionRepositoryInterface;
import io.kestra.core.utils.Hashing;
import io.kestra.core.utils.IdUtils;
import io.kestra.webserver.controllers.api.ServiceAccountController.*;
import io.kestra.webserver.filter.TestAuthFilter;
import io.kestra.webserver.services.identity.IdentityService;
import io.micronaut.context.annotation.Property;
import io.micronaut.http.*;
import io.micronaut.http.MediaType;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.reactor.http.client.ReactorHttpClient;
import jakarta.inject.Inject;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.*;

import static io.micronaut.http.HttpRequest.*;
import static org.assertj.core.api.Assertions.*;
import static org.awaitility.Awaitility.await;

@KestraTest(startRunner = true, startWorker = false, startWorkerController = false)
@Property(name = "kestra.server.identity.enabled", value = "true")
@Property(name = "kestra.secret.store.enabled", value = "true")
@Property(name = "kestra.secret.store.encryption.active-key", value = "test")
@Property(name = "kestra.secret.store.encryption.keys.test", value = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
@Property(name = "micronaut.security.csrf.enabled", value = "false")
@Property(name = "kestra.server.identity.oidc.enabled", value = "true")
@Property(name = "kestra.server.identity.oidc.base-url", value = "https://kestra.example")
@Property(name = "kestra.server.identity.oidc.providers.test.issuer", value = "https://idp.example")
@Property(name = "kestra.server.identity.oidc.providers.test.client-id", value = "test-client")
@Property(name = "kestra.server.identity.oidc.providers.test.client-secret", value = "test-client-secret")
class ServiceAccountControllerTest {
    private static final String BASE = "/api/v1/identity/service-accounts";
    @Inject @Client("/") ReactorHttpClient client;
    @Inject IdentityRepository users;
    @Inject IdentityService identity;
    @Inject ServiceAccountRepository repository;
    @Inject AuditRepository audit;
    @Inject ExecutionRepositoryInterface executions;
    private String administrator;
    private String namespace;
    private LocalServiceAccount account;

    @BeforeEach void setUp() {
        TestAuthFilter.ENABLED = false;
        identity.isInitialized();
        administrator = session(users.findById(IdentityService.OWNER_ID).orElseThrow());
        namespace = "machine.t" + IdUtils.create().toLowerCase(java.util.Locale.ROOT);
        account = create(LocalRole.EDITOR, List.of(namespace));
    }

    @AfterEach void restoreAuth() { TestAuthFilter.ENABLED = true; }

    @Test void shouldManageServiceAccountsWithVersionChecksAndMetadataOnlyResponses() {
        assertThat(client.toBlocking().retrieve(GET(BASE + "/" + account.id()).bearerAuth(administrator), LocalServiceAccount.class)).isEqualTo(account);
        var response = client.toBlocking().exchange(GET(BASE).bearerAuth(administrator), String.class);
        assertThat(response.header("Cache-Control")).isEqualTo("no-store");
        assertThat(response.body()).contains(account.id()).doesNotContain("passwordHash", "passwordSalt");
        var update = new UpdateAccount(account.version(), "Changed", "public", false, LocalRole.VIEWER, List.of(namespace));
        var updated = client.toBlocking().retrieve(PUT(BASE + "/" + account.id(), update).bearerAuth(administrator), LocalServiceAccount.class);
        assertThat(updated.version()).isNotEqualTo(account.version());
        status(PUT(BASE + "/" + account.id(), update).bearerAuth(administrator), 409);
        status(DELETE(BASE + "/" + account.id() + "?version=" + account.version()).bearerAuth(administrator), 409);
        client.toBlocking().exchange(DELETE(BASE + "/" + account.id() + "?version=" + updated.version()).bearerAuth(administrator));
        status(GET(BASE + "/" + account.id()).bearerAuth(administrator), 404);
    }

    @Test void shouldDisplayCredentialsOnceAndNeverExposeHashesOrCredentialsInMetadataOrAudit() {
        var issued = issue(account, Set.of(ApiTokenScope.READ, ApiTokenScope.WRITE), List.of(namespace));
        assertThat(issued.token()).matches("kestra_sa_[A-Za-z0-9_-]{43}");
        assertThat(issued.toString()).doesNotContain(issued.token());
        var stored = repository.token(account.id(), issued.metadata().id()).orElseThrow();
        assertThat(stored.tokenHash()).isEqualTo(Hashing.sha256Hex(issued.token()));
        String metadata = client.toBlocking().retrieve(GET(BASE + "/" + account.id() + "/api-tokens").bearerAuth(administrator));
        assertThat(metadata).contains(issued.metadata().id()).doesNotContain(issued.token(), stored.tokenHash(), "tokenHash", "accountVersion");
        String events = client.toBlocking().retrieve(GET("/api/v1/main/auditlogs/search?resourceId=" + issued.metadata().id()).bearerAuth(administrator));
        assertThat(events).contains("API_TOKEN", issued.metadata().id()).doesNotContain(issued.token(), stored.tokenHash());
    }

    @ParameterizedTest @ValueSource(strings = {"_internal", "-ops", "team.child"})
    void shouldApplyTokenNamespaceGrantsBeforeSearchAndPagination(String suffix) {
        var issued = issue(account, Set.of(ApiTokenScope.READ, ApiTokenScope.WRITE), List.of(namespace + "." + suffix));
        String own = namespace + "." + suffix;
        client.toBlocking().exchange(POST("/api/v1/main/namespaces/" + own + "/secrets", Map.of("key", "TOKEN", "value", "private"))
            .bearerAuth(issued.token()));
        client.toBlocking().exchange(POST("/api/v1/main/namespaces/" + namespace + ".other/secrets", Map.of("key", "OTHER", "value", "other"))
            .bearerAuth(administrator));
        String listing = client.toBlocking().retrieve(GET("/api/v1/main/secrets?page=1&size=1").bearerAuth(issued.token()));
        assertThat(listing).contains("\"total\":1", own, "TOKEN").doesNotContain("OTHER", "private");
        status(POST("/api/v1/main/namespaces/" + namespace + ".other/secrets", Map.of("key", "DENIED", "value", "x")).bearerAuth(issued.token()), 403);
        status(GET("/api/v1/main/namespaces/" + own + "sibling/inherited-secrets").bearerAuth(issued.token()), 403);
    }

    @ParameterizedTest @EnumSource(value = LocalRole.class, names = {"EDITOR", "VIEWER"})
    void shouldNeverAllowReadTokensToMutateEvenForAnEditorAccount(LocalRole role) {
        var selected = create(role, List.of(namespace));
        var issued = issue(selected, Set.of(ApiTokenScope.READ), List.of(namespace));
        assertThat(client.toBlocking().retrieve(GET("/api/v1/identity/me").bearerAuth(issued.token()))).contains("VIEWER", selected.id());
        status(POST("/api/v1/main/namespaces/" + namespace + "/secrets", Map.of("key", "DENIED", "value", "x")).bearerAuth(issued.token()), 403);
    }

    @ParameterizedTest @ValueSource(strings = {"/api/v1/identity/users", "/api/v1/identity/service-accounts", "/api/v1/main/auditlogs/search",
        "/api/v1/identity/oidc/identities"})
    void shouldDenyHumanAndAdministrationRoutesToMachineTokens(String path) {
        var issued = issue(account, Set.of(ApiTokenScope.READ, ApiTokenScope.WRITE), List.of(namespace));
        int actual = status(GET(path).bearerAuth(issued.token()));
        assertThat(actual).isEqualTo(403);
    }

    @ParameterizedTest @ValueSource(strings = {"password", "users", "service-accounts", "oidc/test/link", "oidc/identities/unknown/unlink"})
    void shouldDenyHumanWritesBeforeParsingTheirBodies(String path) {
        var issued = issue(account, Set.of(ApiTokenScope.READ, ApiTokenScope.WRITE), List.of(namespace));
        status(POST("/api/v1/identity/" + path, Map.of()).bearerAuth(issued.token()), 403);
    }

    @Test void shouldRotateAtomicallyAndRejectFurtherUseOrRotationOfTheOldToken() {
        var old = issue(account, Set.of(ApiTokenScope.READ), List.of(namespace));
        var input = input(Set.of(ApiTokenScope.READ), List.of(namespace));
        var replacement = client.toBlocking().retrieve(POST(BASE + "/" + account.id() + "/api-tokens/" + old.metadata().id() + "/rotate", input)
            .bearerAuth(administrator), CreatedToken.class);
        status(GET("/api/v1/identity/me").bearerAuth(old.token()), 401);
        status(GET("/api/v1/identity/me").bearerAuth(replacement.token()), 200);
        status(POST(BASE + "/" + account.id() + "/api-tokens/" + old.metadata().id() + "/rotate", input).bearerAuth(administrator), 409);
        client.toBlocking().exchange(DELETE(BASE + "/" + account.id() + "/api-tokens/" + replacement.metadata().id()).bearerAuth(administrator));
        status(GET("/api/v1/identity/me").bearerAuth(replacement.token()), 401);
    }

    @ParameterizedTest @ValueSource(strings = {"disable", "grants", "role", "delete"})
    void shouldInvalidateTokensImmediatelyAfterAccountAdministration(String action) {
        var issued = issue(account, Set.of(ApiTokenScope.READ), List.of(namespace));
        status(GET("/api/v1/identity/me").bearerAuth(issued.token()), 200);
        if (action.equals("delete")) client.toBlocking().exchange(DELETE(BASE + "/" + account.id() + "?version=" + account.version()).bearerAuth(administrator));
        else {
            var input = new UpdateAccount(account.version(), account.name(), null, action.equals("disable"),
                action.equals("role") ? LocalRole.VIEWER : LocalRole.EDITOR, action.equals("grants") ? List.of(namespace + ".narrow") : List.of(namespace));
            var updated = client.toBlocking().retrieve(PUT(BASE + "/" + account.id(), input).bearerAuth(administrator), LocalServiceAccount.class);
            if (action.equals("disable")) client.toBlocking().exchange(PUT(BASE + "/" + account.id(),
                new UpdateAccount(updated.version(), updated.name(), null, false, updated.role(), updated.namespaces())).bearerAuth(administrator));
        }
        status(GET("/api/v1/identity/me").bearerAuth(issued.token()), 401);
    }

    @ParameterizedTest @ValueSource(strings = {"kestra_sa_bad", "kestra_sa_" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "invalid"})
    void shouldNeverFallBackToAValidOwnerCookieForAnInvalidExplicitCredential(String invalid) {
        status(GET("/api/v1/identity/me").bearerAuth(invalid).cookie(Cookie.of(IdentityService.SESSION_COOKIE, administrator)), 401);
    }

    @Test void shouldRejectMachineCredentialsInCookiesAndPasswordAuthentication() {
        var issued = issue(account, Set.of(ApiTokenScope.READ), List.of(namespace));
        status(GET("/api/v1/identity/me").cookie(Cookie.of(IdentityService.SESSION_COOKIE, issued.token())), 401);
        status(GET("/api/v1/identity/me").basicAuth("service-account:" + account.id(), issued.token()), 401);
    }

    @ParameterizedTest @ValueSource(booleans = {false, true})
    void shouldRequireWriteScopeForFlowCreationAndExecution(boolean write) {
        String allowed = namespace + ".production";
        var issued = issue(account, write ? Set.of(ApiTokenScope.READ, ApiTokenScope.WRITE) : Set.of(ApiTokenScope.READ), List.of(allowed));
        String source = "id: machine_demo\nnamespace: " + allowed + "\ntasks:\n  - id: log\n    type: io.kestra.plugin.core.log.Log\n    message: hello\n";
        client.toBlocking().exchange(POST("/api/v1/main/flows", source).contentType(MediaType.APPLICATION_YAML).bearerAuth(administrator));
        int saved = status(POST("/api/v1/main/flows", source.replace("machine_demo", "machine_created")).contentType(MediaType.APPLICATION_YAML).bearerAuth(issued.token()));
        assertThat(saved).isIn(write ? List.of(200, 201) : List.of(403));
        status(POST("/api/v1/main/executions/" + allowed + "/machine_demo", null).contentType(MediaType.MULTIPART_FORM_DATA).bearerAuth(issued.token()), write ? 200 : 403);
        status(POST("/api/v1/main/executions/" + namespace + ".sibling/machine_demo", null).contentType(MediaType.MULTIPART_FORM_DATA).bearerAuth(issued.token()), 403);
    }

    @Test void shouldAttributeApiOperationsToTheServiceAccountAndNonSecretTokenId() {
        var issued = issue(account, Set.of(ApiTokenScope.READ, ApiTokenScope.WRITE), List.of(namespace));
        client.toBlocking().exchange(POST("/api/v1/main/namespaces/" + namespace + "/secrets", Map.of("key", "AUDITED", "value", "no-leak"))
            .bearerAuth(issued.token()));
        String events = client.toBlocking().retrieve(GET("/api/v1/main/auditlogs/search?userId=" + account.id()).bearerAuth(administrator));
        assertThat(events).contains(account.id(), issued.metadata().id(), "credentialId").doesNotContain("no-leak", issued.token());
    }

    @ParameterizedTest @ValueSource(booleans = {false, true})
    void shouldApplyTokenWriteScopeToTheUpstreamResumePermissionCheck(boolean write) {
        String allowed = namespace + ".production";
        var target = pausedExecution(allowed);
        var outside = pausedExecution(namespace + ".sibling");
        var issued = issue(account, write ? Set.of(ApiTokenScope.READ, ApiTokenScope.WRITE) : Set.of(ApiTokenScope.READ), List.of(allowed));
        var request = GET("/api/v1/main/executions/" + target.getId() + "/actions/resume/allowed").bearerAuth(issued.token());
        if (write) assertThat(client.toBlocking().retrieve(request, Map.class)).containsEntry("allowed", true);
        else status(request, 403);
        status(GET("/api/v1/main/executions/" + outside.getId() + "/actions/resume/allowed").bearerAuth(issued.token()), 404);
        assertThat(executions.findById("main", target.getId()).orElseThrow().getState().getCurrent()).isEqualTo(State.Type.PAUSED);
    }

    @ParameterizedTest @EnumSource(LocalRole.class)
    void shouldApplyLocalRolesToTheUpstreamResumePermissionCheck(LocalRole role) {
        var user = identity.createUser(users.findById(IdentityService.OWNER_ID).orElseThrow(), IdUtils.create() + "@test.example", "Resume member",
            "ValidPassword1", role, List.of(namespace));
        String credential = session(user);
        var own = pausedExecution(namespace + ".child");
        var outside = pausedExecution("other." + namespace);
        var request = GET("/api/v1/main/executions/" + own.getId() + "/actions/resume/allowed").bearerAuth(credential);
        if (role == LocalRole.VIEWER) status(request, 403);
        else assertThat(client.toBlocking().retrieve(request, Map.class)).containsEntry("allowed", true);
        status(GET("/api/v1/main/executions/" + outside.getId() + "/actions/resume/allowed").bearerAuth(credential), role == LocalRole.ADMIN ? 200 : 404);
    }

    @Test void shouldRequireAuthenticationAndKeepMissingResumeTargetsAsNotFound() {
        var target = pausedExecution(namespace);
        status(GET("/api/v1/main/executions/" + target.getId() + "/actions/resume/allowed"), 401);
        status(GET("/api/v1/main/executions/" + IdUtils.create() + "/actions/resume/allowed").bearerAuth(administrator), 404);
        var token = issue(account, Set.of(ApiTokenScope.READ, ApiTokenScope.WRITE), List.of(namespace));
        status(GET("/api/v1/main/executions/" + IdUtils.create() + "/actions/resume/allowed").bearerAuth(token.token()), 404);
    }

    static Stream<Arguments> deniedTokenOperations() {
        return Stream.of("tokens", "issue", "rotate", "revoke").flatMap(operation ->
            Stream.of("anonymous", "VIEWER", "EDITOR", "machine").map(actor -> Arguments.of(operation, actor)));
    }

    @ParameterizedTest @MethodSource("deniedTokenOperations")
    void shouldExposeDeniedTokenOperationsThroughTokenAuditFilters(String operation, String actor) {
        var target = issue(account, Set.of(ApiTokenScope.READ), List.of(namespace));
        var request = tokenRequest(operation, target.metadata().id());
        String actorId = null, credentialId = null;
        if (actor.equals("machine")) {
            var calling = issue(account, Set.of(ApiTokenScope.READ), List.of(namespace));
            request.bearerAuth(calling.token());
            actorId = account.id();
            credentialId = calling.metadata().id();
        } else if (!actor.equals("anonymous")) {
            var user = identity.createUser(users.findById(IdentityService.OWNER_ID).orElseThrow(), IdUtils.create() + "@test.example", "Audited member",
                "ValidPassword1", LocalRole.valueOf(actor), List.of(namespace));
            request.bearerAuth(session(user));
            actorId = user.id();
        }
        Instant start = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        status(request, actor.equals("anonymous") ? 401 : 403);

        boolean individual = operation.equals("rotate") || operation.equals("revoke");
        var query = new AuditQuery(start, null, actorId, null, AuditEvent.Category.ACCESS, AuditEvent.Action.REQUEST,
            AuditEvent.Resource.API_TOKEN, individual ? target.metadata().id() : null, AuditEvent.Outcome.DENIED);
        String expectedActor = actorId, expectedCredential = credentialId;
        await().atMost(Duration.ofSeconds(5)).untilAsserted(() -> {
            var events = audit.find("main", query, 1, 100).stream().filter(event -> event.operation().equals("ServiceAccountController." + operation)).toList();
            assertThat(events).singleElement().satisfies(event -> {
                assertThat(event.resourceId()).isEqualTo(individual ? target.metadata().id() : null);
                assertThat(event.userId()).isEqualTo(expectedActor);
                assertThat(event.credentialId()).isEqualTo(expectedCredential);
            });
        });
        String events = client.toBlocking().retrieve(GET("/api/v1/main/auditlogs/search?resource=API_TOKEN&outcome=DENIED&from=" + start)
            .bearerAuth(administrator));
        assertThat(events).contains("ServiceAccountController." + operation).doesNotContain(target.token());
        assertThat(repository.token(account.id(), target.metadata().id()).orElseThrow().revokedAt()).isNull();
    }

    @ParameterizedTest @ValueSource(strings = {"issue", "rotate", "revoke"})
    void shouldIdentifyTheTokenTargetWhenAdministrationFails(String operation) {
        var target = issue(account, Set.of(ApiTokenScope.READ), List.of(namespace));
        if (operation.equals("rotate")) client.toBlocking().exchange(DELETE(BASE + "/" + account.id() + "/api-tokens/" + target.metadata().id()).bearerAuth(administrator));
        String targetId = operation.equals("revoke") ? "missing-token-" + IdUtils.create() : target.metadata().id();
        var request = operation.equals("issue")
            ? POST(BASE + "/" + account.id() + "/api-tokens", input(Set.of(ApiTokenScope.READ), List.of("outside.grants")))
            : tokenRequest(operation, targetId);
        Instant start = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        status(request.bearerAuth(administrator), operation.equals("issue") ? 422 : operation.equals("rotate") ? 409 : 404);

        var query = new AuditQuery(start, null, IdentityService.OWNER_ID, null, AuditEvent.Category.OPERATION, AuditEvent.Action.REQUEST,
            AuditEvent.Resource.API_TOKEN, operation.equals("issue") ? null : targetId, AuditEvent.Outcome.FAILURE);
        await().atMost(Duration.ofSeconds(5)).untilAsserted(() -> assertThat(audit.find("main", query, 1, 100))
            .singleElement().satisfies(event -> {
                assertThat(event.operation()).isEqualTo("ServiceAccountController." + operation);
                assertThat(event.resourceId()).isEqualTo(operation.equals("issue") ? null : targetId);
            }));
        String events = client.toBlocking().retrieve(GET("/api/v1/main/auditlogs/search?resource=API_TOKEN&outcome=FAILURE&from=" + start)
            .bearerAuth(administrator));
        assertThat(events).contains("ServiceAccountController." + operation).doesNotContain(target.token());
    }

    @Test void shouldKeepSuccessfulAccountAndTokenHttpAuditTargetsDistinct() {
        var target = issue(account, Set.of(ApiTokenScope.READ), List.of(namespace));
        Instant start = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        var replacement = client.toBlocking().retrieve(tokenRequest("rotate", target.metadata().id()).bearerAuth(administrator), CreatedToken.class);
        client.toBlocking().exchange(tokenRequest("revoke", replacement.metadata().id()).bearerAuth(administrator));
        client.toBlocking().exchange(DELETE(BASE + "/" + account.id() + "?version=" + account.version()).bearerAuth(administrator));

        await().atMost(Duration.ofSeconds(5)).untilAsserted(() -> {
            var tokens = audit.find("main", new AuditQuery(start, null, IdentityService.OWNER_ID, null, AuditEvent.Category.OPERATION,
                AuditEvent.Action.REQUEST, AuditEvent.Resource.API_TOKEN, null, AuditEvent.Outcome.SUCCESS), 1, 100).stream()
                .filter(event -> target.metadata().id().equals(event.resourceId()) || replacement.metadata().id().equals(event.resourceId())).toList();
            assertThat(tokens).hasSize(2).anySatisfy(event -> {
                assertThat(event.operation()).isEqualTo("ServiceAccountController.rotate");
                assertThat(event.resourceId()).isEqualTo(target.metadata().id());
            }).anySatisfy(event -> {
                assertThat(event.operation()).isEqualTo("ServiceAccountController.revoke");
                assertThat(event.resourceId()).isEqualTo(replacement.metadata().id());
            });
            assertThat(audit.find("main", new AuditQuery(start, null, IdentityService.OWNER_ID, null, AuditEvent.Category.OPERATION,
                AuditEvent.Action.REQUEST, AuditEvent.Resource.SERVICE_ACCOUNT, account.id(), AuditEvent.Outcome.SUCCESS), 1, 100))
                .singleElement().extracting(AuditEvent::operation).isEqualTo("ServiceAccountController.delete");
        });
    }

    @ParameterizedTest @ValueSource(strings = {"EDITOR", "VIEWER"})
    void shouldDenyAccountAndTokenManagementToNonAdministrators(String role) {
        var user = identity.createUser(users.findById(IdentityService.OWNER_ID).orElseThrow(), IdUtils.create() + "@test.example", "Member", "ValidPassword1",
            LocalRole.valueOf(role), List.of(namespace));
        String token = session(user);
        status(GET(BASE).bearerAuth(token), 403);
        status(POST(BASE, new CreateAccount("No", null, LocalRole.VIEWER, List.of())).bearerAuth(token), 403);
        status(GET(BASE + "/" + account.id() + "/api-tokens").bearerAuth(token), 403);
        status(POST(BASE + "/" + account.id() + "/api-tokens", input(Set.of(ApiTokenScope.READ), List.of(namespace))).bearerAuth(token), 403);
        status(DELETE(BASE + "/" + account.id() + "?version=" + account.version()).bearerAuth(token), 403);
    }

    static Stream<Arguments> invalidGrants() {
        return Stream.of(Arguments.of(List.of("*")), Arguments.of(List.of("other")), Arguments.of(List.of("a..b")),
            Arguments.of(List.of()), Arguments.of(List.of("Company")), Arguments.of(List.of("a/../b")));
    }

    @ParameterizedTest @MethodSource("invalidGrants")
    void shouldRejectInvalidOrBroaderTokenGrants(List<String> grants) {
        status(POST(BASE + "/" + account.id() + "/api-tokens", input(Set.of(ApiTokenScope.READ), grants)).bearerAuth(administrator), 422);
    }

    private LocalServiceAccount create(LocalRole role, List<String> grants) {
        return client.toBlocking().retrieve(POST(BASE, new CreateAccount("CI", "public", role, grants)).bearerAuth(administrator), LocalServiceAccount.class);
    }

    private CreatedToken issue(LocalServiceAccount selected, Set<ApiTokenScope> scopes, List<String> grants) {
        var response = client.toBlocking().exchange(POST(BASE + "/" + selected.id() + "/api-tokens", input(scopes, grants)).bearerAuth(administrator), CreatedToken.class);
        assertThat(response.code()).isEqualTo(201);
        assertThat(response.header("Cache-Control")).isEqualTo("no-store");
        return response.body();
    }

    private CreateToken input(Set<ApiTokenScope> scopes, List<String> grants) { return new CreateToken("CI token", scopes, grants, Instant.now().plusSeconds(3600)); }

    private Execution pausedExecution(String executionNamespace) {
        return executions.save(Execution.builder().id(IdUtils.create()).tenantId("main").namespace(executionNamespace)
            .flowId("resume_permission").flowRevision(1).state(new State(State.Type.PAUSED)).build());
    }

    private MutableHttpRequest<?> tokenRequest(String operation, String tokenId) {
        String path = BASE + "/" + account.id() + "/api-tokens";
        return switch (operation) {
            case "tokens" -> GET(path);
            case "issue" -> POST(path, input(Set.of(ApiTokenScope.READ), List.of(namespace)));
            case "rotate" -> POST(path + "/" + tokenId + "/rotate", input(Set.of(ApiTokenScope.READ), List.of(namespace)));
            case "revoke" -> DELETE(path + "/" + tokenId);
            default -> throw new IllegalArgumentException(operation);
        };
    }

    private String session(LocalUser user) {
        String value = IdUtils.create().repeat(3).substring(0, 43);
        users.createSession(new LocalSession(Hashing.sha256Hex(value), user.id(), user.authVersion(), Instant.now().plusSeconds(3600)));
        return value;
    }

    private int status(MutableHttpRequest<?> request) {
        try { return client.toBlocking().exchange(request).code(); }
        catch (HttpClientResponseException failure) { return failure.getStatus().getCode(); }
    }
    private void status(MutableHttpRequest<?> request, int expected) { assertThat(status(request)).describedAs(request.getMethod() + " " + request.getPath()).isEqualTo(expected); }
}
