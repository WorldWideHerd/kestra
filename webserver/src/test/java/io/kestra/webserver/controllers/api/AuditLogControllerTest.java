package io.kestra.webserver.controllers.api;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.kestra.core.audit.AuditEvent;
import io.kestra.core.audit.AuditQuery;
import io.kestra.core.audit.AuditRepository;
import io.kestra.core.identity.IdentityRepository;
import io.kestra.core.identity.LocalRole;
import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.core.utils.IdUtils;
import io.kestra.core.models.executions.Execution;
import io.kestra.core.models.flows.State;
import io.kestra.core.repositories.ExecutionRepositoryInterface;
import io.kestra.webserver.controllers.api.IdentityController.ApiUser;
import io.kestra.webserver.filter.TestAuthFilter;
import io.kestra.webserver.services.identity.IdentityService;

import io.micronaut.context.annotation.Property;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.MediaType;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.reactor.http.client.ReactorHttpClient;
import jakarta.inject.Inject;

import static io.micronaut.http.HttpRequest.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@KestraTest(startWorker = false, startWorkerController = false)
@Property(name = "kestra.server.identity.enabled", value = "true")
@Property(name = "micronaut.security.csrf.enabled", value = "false")
class AuditLogControllerTest {
    private static final String PASSWORD = "AuditPassword1";
    private static final String SEARCH = "/api/v1/main/auditlogs/search";
    @Inject @Client("/") ReactorHttpClient client;
    @Inject AuditRepository audit;
    @Inject IdentityRepository identities;
    @Inject IdentityService identity;
    @Inject ExecutionRepositoryInterface executions;

    @BeforeEach
    void disableAutomaticAuthentication() {
        TestAuthFilter.ENABLED = false;
        identity.isInitialized();
    }

    @AfterEach
    void restoreAutomaticAuthentication() {
        TestAuthFilter.ENABLED = true;
    }

    @Test
    void persistsAccountPermissionChangesAndCorrelatesTheHttpOutcome() {
        ApiUser user = create(LocalRole.VIEWER);
        var creation = subject(user.id(), AuditEvent.Category.ACCOUNT);
        assertThat(creation).hasSize(1);
        AuditEvent first = creation.getFirst();
        assertThat(first.action()).isEqualTo(AuditEvent.Action.CREATE);
        assertThat(first.userId()).isEqualTo(IdentityService.OWNER_ID);
        assertThat(first.accountChange().before()).isNull();
        assertThat(first.accountChange().after().role()).isEqualTo(LocalRole.VIEWER);
        assertThat(first.requestId()).isNotBlank();
        assertThat(all()).anySatisfy(event -> {
            assertThat(event.requestId()).isEqualTo(first.requestId());
            assertThat(event.category()).isEqualTo(AuditEvent.Category.OPERATION);
            assertThat(event.outcome()).isEqualTo(AuditEvent.Outcome.SUCCESS);
        });
        client.toBlocking().exchange(admin(PUT("/api/v1/identity/users/" + user.id(), Map.of("name", "Updated", "disabled", true,
            "role", "EDITOR", "namespaces", List.of("changed.team"), "password", "NewAuditPassword1"))));
        AuditEvent changed = subject(user.id(), AuditEvent.Category.ACCOUNT).stream().filter(e -> AuditEvent.Action.UPDATE == e.action()).findFirst().orElseThrow();
        assertThat(changed.accountChange().before().role()).isEqualTo(LocalRole.VIEWER);
        assertThat(changed.accountChange().after().role()).isEqualTo(LocalRole.EDITOR);
        assertThat(changed.accountChange().after().namespaces()).containsExactly("changed.team");
        assertThat(changed.accountChange().after().disabled()).isTrue();
        assertThat(changed.accountChange().passwordChanged()).isTrue();
    }

    @Test
    void loginLogoutAndSelfPasswordChangesAreAttributedWithoutStoringCredentials() {
        ApiUser user = create(LocalRole.VIEWER);
        Cookie cookie = session(user);
        var login = actor(user.id(), AuditEvent.Category.AUTHENTICATION);
        assertThat(login).hasSize(1);
        assertThat(login.getFirst().action()).isEqualTo(AuditEvent.Action.LOGIN);
        assertThat(login.getFirst().outcome()).isEqualTo(AuditEvent.Outcome.SUCCESS);
        client.toBlocking().exchange(POST("/api/v1/logout", Map.of()).cookie(cookie));
        assertThat(actor(user.id(), AuditEvent.Category.AUTHENTICATION)).anySatisfy(event -> {
            assertThat(event.action()).isEqualTo(AuditEvent.Action.LOGOUT);
            assertThat(event.userId()).isEqualTo(user.id());
        });
        client.toBlocking().exchange(POST("/api/v1/identity/password", Map.of("currentPassword", PASSWORD, "password", "RotatedPassword1"))
            .basicAuth(user.email(), PASSWORD));
        assertThat(subject(user.id(), AuditEvent.Category.ACCOUNT)).anySatisfy(event -> {
            assertThat(event.action()).isEqualTo(AuditEvent.Action.PASSWORD_CHANGE);
            assertThat(event.userId()).isEqualTo(user.id());
            assertThat(event.accountChange().passwordChanged()).isTrue();
        });
        var stored = identities.findById(user.id()).orElseThrow();
        String json = client.toBlocking().retrieve(admin(GET(SEARCH + "?userId=" + user.id())));
        assertThat(json).doesNotContain(PASSWORD, "RotatedPassword1", cookie.getValue(), stored.passwordHash(), stored.passwordSalt(), stored.authVersion(), user.email(), user.name());
    }

    @ParameterizedTest
    @ValueSource(strings = {"unknown", "wrong-password", "disabled"})
    void failedLoginsAreAnonymousAndNeverPersistSubmittedCredentials(String mode) {
        ApiUser user = create(LocalRole.VIEWER);
        if (mode.equals("disabled")) client.toBlocking().exchange(admin(PUT("/api/v1/identity/users/" + user.id(), Map.of("name", user.name(), "disabled", true))));
        Instant start = Instant.now();
        String email = mode.equals("unknown") ? IdUtils.create() + "@private.example" : user.email();
        var request = POST("/api/v1/login?token=QuerySecret1", Map.of("username", email, "password", mode.equals("wrong-password") ? "WrongPassword1" : PASSWORD));
        status(request, 401);
        var failed = audit.find("main", new AuditQuery(start, null, null, null, AuditEvent.Category.AUTHENTICATION, AuditEvent.Action.LOGIN, null, null, null), 1, 25);
        assertThat(failed).hasSize(1);
        assertThat(failed.getFirst().userId()).isNull();
        assertThat(failed.getFirst().outcome()).isEqualTo(AuditEvent.Outcome.DENIED);
        assertThat(failed.getFirst().operation()).isEqualTo("MiscController.login");
        assertThat(failed.getFirst().status()).isEqualTo(401);
    }

    @ParameterizedTest
    @EnumSource(value = LocalRole.class, names = {"VIEWER", "EDITOR"})
    void onlyAdministratorsCanSearchAuditEventsAndTheDenialIsRecorded(LocalRole role) {
        ApiUser user = create(role);
        status(GET(SEARCH).basicAuth(user.email(), PASSWORD), 403);
        assertThat(actor(user.id(), AuditEvent.Category.ACCESS)).anySatisfy(event -> {
            assertThat(event.resource()).isEqualTo(AuditEvent.Resource.AUDIT_LOG);
            assertThat(event.outcome()).isEqualTo(AuditEvent.Outcome.DENIED);
            assertThat(event.status()).isEqualTo(403);
        });
    }

    @Test
    void unauthenticatedSearchIsRejectedAndReadSearchesDoNotAuditThemselves() {
        status(GET(SEARCH), 401);
        long count = audit.find("main", AuditQuery.all(), 1, 1).getTotal();
        var response = client.toBlocking().exchange(admin(GET(SEARCH + "?page=1&size=1")), Map.class);
        assertThat(response.code()).isEqualTo(200);
        assertThat(response.header("Cache-Control")).isEqualTo("no-store");
        assertThat(response.body()).containsKeys("results", "total");
        assertThat(audit.find("main", AuditQuery.all(), 1, 1).getTotal()).isEqualTo(count);
    }

    @ParameterizedTest
    @ValueSource(strings = {"page=0", "page=-1", "size=0", "size=-1", "size=1001", "page=2147483647&size=1000",
        "from=not-a-date", "from=2026-12-01T10:00:00Z&to=2026-12-01T10:00:00Z", "from=2026-12-02T10:00:00Z&to=2026-12-01T10:00:00Z",
        "category=UNKNOWN", "outcome=UNKNOWN", "action=UNKNOWN", "resource=UNKNOWN"})
    void invalidSearchInputsProduceClientErrors(String query) {
        assertThatThrownBy(() -> client.toBlocking().exchange(admin(GET(SEARCH + "?" + query))))
            .isInstanceOfSatisfying(HttpClientResponseException.class, failure -> assertThat(failure.getStatus().getCode()).isBetween(400, 422));
    }

    @ParameterizedTest
    @ValueSource(strings = {"userId", "namespace", "resourceId"})
    void rejectsOversizedSearchIdentifiers(String field) {
        int limit = switch (field) {case "userId" -> 256; case "namespace" -> 150; default -> 2048;};
        assertThatThrownBy(() -> client.toBlocking().exchange(admin(GET(SEARCH + "?" + field + "=" + "x".repeat(limit + 1)))))
            .isInstanceOfSatisfying(HttpClientResponseException.class, failure -> assertThat(failure.getStatus().getCode()).isBetween(400, 422));
    }

    @Test
    void combinedFiltersPaginationAndTotalsWorkThroughTheHttpApi() {
        ApiUser user = create(LocalRole.VIEWER);
        session(user);
        String query = "?userId=" + user.id() + "&category=AUTHENTICATION&action=LOGIN&resource=ACCOUNT&outcome=SUCCESS&page=1&size=1";
        Map<?, ?> first = client.toBlocking().retrieve(admin(GET(SEARCH + query)), Map.class);
        assertThat((List<?>) first.get("results")).hasSize(1);
        assertThat(((Number) first.get("total")).intValue()).isEqualTo(1);
        Map<?, ?> second = client.toBlocking().retrieve(admin(GET(SEARCH + query.replace("page=1", "page=2"))), Map.class);
        assertThat((List<?>) second.get("results")).isEmpty();
        assertThat(((Number) second.get("total")).intValue()).isEqualTo(1);
    }

    @Test
    void rejectedAccountMutationHasNoSuccessfulAccountChange() {
        ApiUser viewer = create(LocalRole.VIEWER);
        int before = subject(viewer.id(), AuditEvent.Category.ACCOUNT).size();
        status(PUT("/api/v1/identity/users/" + viewer.id(), Map.of("name", "attempt", "disabled", false, "role", "ADMIN"))
            .basicAuth(viewer.email(), PASSWORD), 403);
        assertThat(subject(viewer.id(), AuditEvent.Category.ACCOUNT)).hasSize(before);
        assertThat(actor(viewer.id(), AuditEvent.Category.ACCESS)).hasSize(1);
        assertThat(identities.findById(viewer.id()).orElseThrow().role()).isEqualTo(LocalRole.VIEWER);
    }

    @Test
    void flowChangesRecordIdentifiersAndDoNotStoreSourceOrQuerySecrets() {
        String id = "audit_" + IdUtils.create().toLowerCase();
        String namespace = "audit.team";
        String yaml = "id: " + id + "\nnamespace: " + namespace + "\ndescription: SecretFlowDescription1\ntasks:\n  - id: log\n    type: io.kestra.plugin.core.log.Log\n    message: SecretFlowMessage1\n";
        client.toBlocking().exchange(admin(POST("/api/v1/main/flows?token=SecretQuery1", yaml).contentType(MediaType.APPLICATION_YAML)));
        client.toBlocking().exchange(admin(DELETE("/api/v1/main/flows/" + namespace + "/" + id)));
        var changes = subject(id, AuditEvent.Category.RESOURCE);
        assertThat(changes).extracting(AuditEvent::action).contains(AuditEvent.Action.CREATE, AuditEvent.Action.DELETE);
        assertThat(changes).allSatisfy(event -> {
            assertThat(event.userId()).isEqualTo(IdentityService.OWNER_ID);
            assertThat(event.namespace()).isEqualTo(namespace);
            assertThat(event.outcome()).isEqualTo(AuditEvent.Outcome.REPORTED);
        });
        String json = client.toBlocking().retrieve(admin(GET(SEARCH + "?resourceId=" + id)));
        assertThat(json).doesNotContain("SecretFlowDescription1", "SecretFlowMessage1", "SecretQuery1", "\"tasks\"", "\"source\"");
    }

    @Test
    void kvWritesAndDeletesRecordKeyMetadataWithoutValuesOrDescriptions() {
        String key = IdUtils.create();
        String url = "/api/v1/main/namespaces/audit.team/kv/" + key;
        client.toBlocking().exchange(admin(PUT(url, "SecretKvValue1").contentType(MediaType.TEXT_PLAIN).header("description", "SecretDescription1")));
        client.toBlocking().exchange(admin(DELETE(url)));
        var changes = subject(key, AuditEvent.Category.RESOURCE);
        assertThat(changes).extracting(AuditEvent::action).contains(AuditEvent.Action.UPDATE, AuditEvent.Action.DELETE);
        assertThat(changes).allSatisfy(event -> assertThat(event.outcome()).isEqualTo(AuditEvent.Outcome.SUCCESS));
        String json = client.toBlocking().retrieve(admin(GET(SEARCH + "?resourceId=" + key)));
        assertThat(json).doesNotContain("SecretKvValue1", "SecretDescription1");
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void bulkDeletionKeepsEachActorAndDistinguishesAcceptedRequests(boolean async) {
        String first = IdUtils.create();
        String second = IdUtils.create();
        for (String id : List.of(first, second)) executions.save(Execution.builder().id(id).tenantId("main").namespace("audit.team").flowId("audit")
            .flowRevision(1).state(new State().withState(State.Type.SUCCESS)).build());
        Instant start = Instant.now();
        var response = client.toBlocking().exchange(admin(DELETE("/api/v1/main/executions/by-ids?async=" + async + "&deleteStorage=false", List.of(first, second))));
        assertThat(response.code()).isEqualTo(async ? 202 : 200);
        org.awaitility.Awaitility.await().atMost(java.time.Duration.ofSeconds(15)).untilAsserted(() -> {
            for (String id : List.of(first, second)) {
                assertThat(executions.findById("main", id)).isEmpty();
                assertThat(subject(id, AuditEvent.Category.RESOURCE)).hasSize(1).allSatisfy(event -> {
                    assertThat(event.action()).isEqualTo(AuditEvent.Action.DELETE);
                    assertThat(event.userId()).isEqualTo(IdentityService.OWNER_ID);
                    assertThat(event.outcome()).isEqualTo(AuditEvent.Outcome.REPORTED);
                });
            }
        });
        var operations = audit.find("main", new AuditQuery(start, null, IdentityService.OWNER_ID, null, AuditEvent.Category.OPERATION,
            null, AuditEvent.Resource.EXECUTION, null, null), 1, 25);
        assertThat(operations).hasSize(1).allSatisfy(event -> assertThat(event.outcome()).isEqualTo(async ? AuditEvent.Outcome.ACCEPTED : AuditEvent.Outcome.SUCCESS));
    }

    private ApiUser create(LocalRole role) {
        return client.toBlocking().retrieve(admin(POST("/api/v1/identity/users", Map.of("email", IdUtils.create().toLowerCase() + "@private.example",
            "name", "Private Name", "password", PASSWORD, "role", role.name(), "namespaces", List.of("audit.team")))), ApiUser.class);
    }

    private Cookie session(ApiUser user) {
        return client.toBlocking().exchange(POST("/api/v1/login", Map.of("username", user.email(), "password", PASSWORD)))
            .getCookies().findCookie(IdentityService.SESSION_COOKIE).orElseThrow();
    }

    private static <T> MutableHttpRequest<T> admin(MutableHttpRequest<T> request) {
        return request.basicAuth("admin@kestra.io", "Kestra123");
    }

    private void status(HttpRequest<?> request, int code) {
        assertThatThrownBy(() -> client.toBlocking().exchange(request)).isInstanceOfSatisfying(HttpClientResponseException.class,
            failure -> assertThat(failure.getStatus().getCode()).isEqualTo(code));
    }

    private List<AuditEvent> subject(String id, AuditEvent.Category category) {
        return audit.find("main", new AuditQuery(null, null, null, null, category, null, null, id, null), 1, 1000);
    }

    private List<AuditEvent> actor(String id, AuditEvent.Category category) {
        return audit.find("main", new AuditQuery(null, null, id, null, category, null, null, null, null), 1, 1000);
    }

    private List<AuditEvent> all() {
        return audit.find("main", AuditQuery.all(), 1, 1000);
    }
}
