package io.kestra.webserver.controllers.api;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.kestra.core.identity.IdentityRepository;
import io.kestra.core.audit.AuditEvent;
import io.kestra.core.audit.AuditQuery;
import io.kestra.core.identity.LocalRole;
import io.kestra.core.identity.LocalSession;
import io.kestra.core.identity.LocalUser;
import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.core.models.executions.Execution;
import io.kestra.core.models.Label;
import io.kestra.core.models.executions.LogEntry;
import io.kestra.core.models.flows.State;
import io.kestra.core.models.flows.GenericFlow;
import io.kestra.core.repositories.ExecutionRepositoryInterface;
import io.kestra.core.repositories.FlowRepositoryInterface;
import io.kestra.core.repositories.LogDataStoreInterface;
import io.kestra.core.storages.NamespaceFactory;
import io.kestra.core.utils.Hashing;
import io.kestra.core.utils.IdUtils;
import io.kestra.webserver.filter.TestAuthFilter;
import io.kestra.webserver.services.identity.IdentityService;
import io.kestra.mcp.KestraMcpTransportContext;
import io.kestra.mcp.McpToolService;
import io.kestra.core.notification.NotificationRepositoryInterface;
import io.kestra.core.notification.model.Notification;
import io.modelcontextprotocol.server.McpAsyncServerExchange;
import io.modelcontextprotocol.spec.McpSchema;

import io.micronaut.context.annotation.Property;
import io.micronaut.core.type.Argument;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.MediaType;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.http.client.multipart.MultipartBody;
import io.micronaut.reactor.http.client.ReactorHttpClient;
import jakarta.inject.Inject;

import static io.micronaut.http.HttpRequest.DELETE;
import static io.micronaut.http.HttpRequest.GET;
import static io.micronaut.http.HttpRequest.POST;
import static io.micronaut.http.HttpRequest.PUT;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

@KestraTest(startRunner = true, startWorker = false, startWorkerController = false)
@Property(name = "kestra.server.identity.enabled", value = "true")
@Property(name = "micronaut.security.csrf.enabled", value = "false")
class IdentityRbacIntegrationTest {
    @Inject @Client("/")
    ReactorHttpClient client;
    @Inject IdentityRepository users;
    @Inject IdentityService identity;
    @Inject FlowRepositoryInterface flows;
    @Inject ExecutionRepositoryInterface executions;
    @Inject LogDataStoreInterface logs;
    @Inject NamespaceFactory namespaces;
    @Inject McpToolService mcpTools;
    @Inject NotificationRepositoryInterface notifications;
    @Inject io.kestra.core.audit.AuditRepository audit;

    private final Map<LocalRole, String> tokens = new HashMap<>();
    private String allowed;
    private String denied;
    private String ownExecution;
    private String otherExecution;
    private LocalUser viewer;
    private LocalUser editor;
    private String ownerToken;

    @BeforeEach
    void setUp() throws Exception {
        TestAuthFilter.ENABLED = false;
        identity.isInitialized();
        ownerToken = token(users.findById(IdentityService.OWNER_ID).orElseThrow());
        String suffix = IdUtils.create().toLowerCase();
        allowed = "rbac.t" + suffix;
        denied = allowed + "evil";
        for (LocalRole role : LocalRole.values()) {
            LocalUser user = account(role, List.of(allowed));
            tokens.put(role, token(user));
            if (role == LocalRole.EDITOR) editor = user;
            if (role == LocalRole.VIEWER) viewer = user;
        }
        ownExecution = fixture(allowed);
        fixture(allowed + ".child");
        otherExecution = fixture(denied);
        namespaces.of("main", allowed).putFile(java.nio.file.Path.of("/example.txt"),
            new ByteArrayInputStream("visible".getBytes(StandardCharsets.UTF_8)));
        namespaces.of("main", denied).putFile(java.nio.file.Path.of("/example.txt"),
            new ByteArrayInputStream("hidden".getBytes(StandardCharsets.UTF_8)));
        client.toBlocking().exchange(PUT("/api/v1/main/namespaces/" + allowed + "/kv/example", "value")
            .contentType(MediaType.TEXT_PLAIN).bearerAuth(tokens.get(LocalRole.ADMIN)));
    }

    @AfterEach
    void restoreAutomaticAuth() {
        TestAuthFilter.ENABLED = true;
    }

    @ParameterizedTest(name = "viewer may read {0}")
    @ValueSource(strings = {"flows/{ns}/example", "flows/{ns}/example/revisions", "flows/{ns}/example/tasks/log", "flows/{ns}/example/graph",
        "executions/{execution}", "executions/{execution}/graph", "executions/{execution}/flow", "outputs/executions/{execution}",
        "outputs/tasks/{execution}", "metrics/{execution}", "logs/{execution}", "namespaces/{ns}", "namespaces/{ns}/files/directory",
        "namespaces/{ns}/files?path=/example.txt", "namespaces/{ns}/files/revisions?path=/example.txt", "namespaces/{ns}/kv/example"})
    void shouldAllowViewerReadsInTheirNamespace(String path) {
        org.junit.jupiter.api.Assumptions.assumeFalse(System.getProperty("os.name").startsWith("Windows") &&
            (path.equals("namespaces/{ns}/files/directory") || path.equals("namespaces/{ns}/files?path=/example.txt")),
            "Namespace file storage uses Unix paths; the existing Windows path issue also affects administrator reads.");
        assertThat(client.toBlocking().exchange(GET(url(path, false)).bearerAuth(tokens.get(LocalRole.VIEWER))).code()).isEqualTo(200);
    }

    @ParameterizedTest(name = "cross-namespace resource {0}")
    @ValueSource(strings = {"flows/{ns}/example", "flows/{ns}/example/revisions", "flows/{ns}/example/tasks/log", "flows/{ns}/example/graph",
        "namespaces/{ns}", "namespaces/{ns}/files/directory", "namespaces/{ns}/files?path=/example.txt", "namespaces/{ns}/kv/example"})
    void shouldDenyCrossNamespaceReadsForBothRestrictedRoles(String path) {
        for (LocalRole role : List.of(LocalRole.VIEWER, LocalRole.EDITOR)) {
            assertStatus(GET(url(path, true)).bearerAuth(tokens.get(role)), 403);
        }
    }

    @ParameterizedTest(name = "cross-namespace execution {0}")
    @ValueSource(strings = {"executions/{execution}", "executions/{execution}/graph", "executions/{execution}/flow",
        "outputs/executions/{execution}", "outputs/tasks/{execution}", "metrics/{execution}", "logs/{execution}"})
    void shouldNotDiscloseExecutionsOutsideTheCallersScope(String path) {
        for (LocalRole role : List.of(LocalRole.VIEWER, LocalRole.EDITOR)) {
            assertStatus(GET(url(path, true)).bearerAuth(tokens.get(role)), 404);
        }
    }

    @ParameterizedTest(name = "viewer mutation {0} {1}")
    @MethodSource("viewerMutations")
    void shouldDenyViewerMutationsEvenInTheirOwnNamespace(String method, String path, String body) {
        MutableHttpRequest<?> request = switch (method) {
            case "DELETE" -> DELETE(url(path, false));
            case "PUT" -> PUT(url(path, false), body);
            default -> POST(url(path, false), body);
        };
        if (!method.equals("DELETE") && path.startsWith("flows/")) request.contentType(MediaType.APPLICATION_YAML);
        if (!method.equals("DELETE") && path.contains("/kv/")) request.contentType(MediaType.TEXT_PLAIN);
        assertStatus(request.bearerAuth(tokens.get(LocalRole.VIEWER)), 403);
    }

    static Stream<Arguments> viewerMutations() {
        return Stream.of(
            Arguments.of("DELETE", "flows/{ns}/example", ""),
            Arguments.of("PUT", "flows/{ns}/example", "id: example\nnamespace: ignored\ntasks: []"),
            Arguments.of("PUT", "namespaces/{ns}/kv/example", "changed"),
            Arguments.of("DELETE", "namespaces/{ns}/kv/example", ""),
            Arguments.of("DELETE", "namespaces/{ns}/files?path=/example.txt", ""),
            Arguments.of("POST", "namespaces/{ns}/files/directory?path=/new", ""),
            Arguments.of("DELETE", "executions/{execution}", ""),
            Arguments.of("DELETE", "executions/{execution}/actions/kill", ""),
            Arguments.of("POST", "executions/{execution}/actions/restart", ""),
            Arguments.of("POST", "executions/{execution}/actions/replay", ""),
            Arguments.of("POST", "executions/{execution}/actions/pause", ""),
            Arguments.of("POST", "executions/{execution}/actions/unqueue", ""),
            Arguments.of("POST", "executions/{execution}/actions/force-run", "")
        );
    }

    @ParameterizedTest(name = "restricted instance endpoint {0}")
    @ValueSource(strings = {"/api/v1/main/cluster/services/fake", "/api/v1/main/usages/all", "/api/v1/main/namespaces/" + "other/dependencies",
        "/api/v1/main/secrets", "/api/v1/main/ai/usage", "/api/v1/main/flows/other/example/dependencies", "/api/v1/plugins/install/00000000-0000-0000-0000-000000000001"})
    void shouldRequireAnAdministratorForInstanceWideOrUnscopedEndpoints(String path) {
        for (LocalRole role : List.of(LocalRole.EDITOR, LocalRole.VIEWER)) {
            assertStatus(GET(path).bearerAuth(tokens.get(role)), 403);
        }
    }

    @Test
    void shouldFilterSearchTotalsDistinctNamespacesAndExportsBeforePagination() {
        String bearer = tokens.get(LocalRole.VIEWER);
        String result = client.toBlocking().retrieve(GET("/api/v1/main/flows/search?size=1").bearerAuth(bearer));
        assertThat(result).contains("\"total\":2").doesNotContain(denied);
        String second = client.toBlocking().retrieve(GET("/api/v1/main/flows/search?size=1&page=2").bearerAuth(bearer));
        assertThat(second).contains("\"total\":2").doesNotContain(denied);
        for (String path : List.of("flows/distinct-namespaces", "namespaces/search", "executions/search", "logs/search", "kv")) {
            String body = client.toBlocking().retrieve(GET("/api/v1/main/" + path).bearerAuth(bearer));
            assertThat(body).doesNotContain(denied).contains(allowed);
        }
        String hostileFilter = "/api/v1/main/flows/search?filters[namespace][STARTS_WITH]=rbac";
        assertThat(client.toBlocking().retrieve(GET(hostileFilter).bearerAuth(bearer))).doesNotContain(denied).contains("\"total\":2");
        byte[] archive = client.toBlocking().retrieve(GET("/api/v1/main/flows/export/by-query").bearerAuth(bearer), byte[].class);
        try (var zip = new java.util.zip.ZipInputStream(new ByteArrayInputStream(archive))) {
            for (var entry = zip.getNextEntry(); entry != null; entry = zip.getNextEntry()) {
                assertThat(entry.getName()).doesNotContain(denied);
                assertThat(new String(zip.readAllBytes(), StandardCharsets.UTF_8)).doesNotContain(denied);
            }
        } catch (java.io.IOException e) {
            throw new AssertionError(e);
        }
    }

    @Test
    void shouldReturnNoDataWithoutNamespaceGrants() {
        String bearer = token(account(LocalRole.VIEWER, List.of()));
        for (String path : List.of("flows/search", "executions/search", "namespaces/search", "logs/search", "kv")) {
            String body = client.toBlocking().retrieve(GET("/api/v1/main/" + path).bearerAuth(bearer));
            assertThat(body).doesNotContain(allowed, denied).contains("\"total\":0");
        }
        assertStatus(GET(url("flows/{ns}/example", false)).bearerAuth(bearer), 403);
    }

    @Test
    void shouldScopeDashboardRowsAggregatesAndExportsToTheSameVisibleExecutions() {
        String chart = """
            id: rbac_executions
            type: io.kestra.plugin.core.dashboard.chart.Table
            data:
              type: io.kestra.plugin.core.dashboard.data.Executions
              columns:
                namespace:
                  field: NAMESPACE
                state:
                  field: STATE
            """;
        Map<String, String> request = Map.of("chart", chart);
        String bearer = tokens.get(LocalRole.VIEWER);
        String preview = client.toBlocking().retrieve(POST("/api/v1/main/dashboards/charts/preview", request).bearerAuth(bearer));
        assertThat(preview).contains(allowed).doesNotContain(denied).contains("\"total\":2");
        String counts = client.toBlocking().retrieve(POST("/api/v1/main/dashboards/charts/state-counts", request).bearerAuth(bearer));
        assertThat(counts).contains("\"SUCCESS\":2");
        byte[] csv = client.toBlocking().retrieve(POST("/api/v1/main/dashboards/charts/export", request).bearerAuth(bearer), byte[].class);
        assertThat(new String(csv, StandardCharsets.UTF_8)).contains(allowed).doesNotContain(denied);
    }

    @Test
    void shouldNotExpandAnotherNamespacesSubflowThroughAnAccessibleExecutionGraph() {
        String sensitive = "cross_namespace_hidden_task";
        flows.create(GenericFlow.fromYaml("main", "id: hidden_subflow\nnamespace: " + denied + "\ntasks:\n  - id: " + sensitive + "\n    type: io.kestra.plugin.core.log.Log\n    message: hidden\n"));
        var parent = flows.create(GenericFlow.fromYaml("main", "id: parent\nnamespace: " + allowed + "\ntasks:\n  - id: invoke\n    type: io.kestra.plugin.core.flow.Subflow\n    namespace: " + denied + "\n    flowId: hidden_subflow\n"));
        var execution = executions.save(Execution.builder().id(IdUtils.create()).tenantId("main").namespace(allowed).flowId("parent")
            .flowRevision(parent.getRevision()).state(new State().withState(State.Type.SUCCESS)).build());
        String endpoint = "/api/v1/main/executions/" + execution.getId() + "/graph?subflows=root.invoke";
        String ownerGraph = client.toBlocking().retrieve(GET(endpoint).bearerAuth(ownerToken));
        assertThat(ownerGraph).contains(sensitive);
        String viewerGraph = client.toBlocking().retrieve(GET(endpoint.substring(0, endpoint.indexOf('?'))).bearerAuth(tokens.get(LocalRole.VIEWER)));
        assertThat(viewerGraph).doesNotContain(sensitive);
        assertStatus(GET(endpoint).bearerAuth(tokens.get(LocalRole.VIEWER)), 404);
    }

    @Test
    void shouldAllowEditorChangesOnlyWithinTheGrantedSubtree() {
        String bearer = tokens.get(LocalRole.EDITOR);
        client.toBlocking().exchange(POST("/api/v1/main/flows", source(allowed + ".child", "created"))
            .contentType(MediaType.APPLICATION_YAML).bearerAuth(bearer));
        assertStatus(POST("/api/v1/main/flows", source(denied, "created")).contentType(MediaType.APPLICATION_YAML).bearerAuth(bearer), 403);
        assertStatus(PUT(url("flows/{ns}/example", false), source(denied, "example"))
            .contentType(MediaType.APPLICATION_YAML).bearerAuth(bearer), 403);
        client.toBlocking().exchange(PUT(url("namespaces/{ns}/kv/example", false), "changed").contentType(MediaType.TEXT_PLAIN).bearerAuth(bearer));
        assertThat(client.toBlocking().retrieve(GET(url("namespaces/{ns}/kv/example", false)).bearerAuth(bearer))).contains("changed");
        assertStatus(PUT(url("namespaces/{ns}/kv/example", true), "hidden").contentType(MediaType.TEXT_PLAIN).bearerAuth(bearer), 403);
        client.toBlocking().exchange(DELETE(url("flows/{ns}/example", false)).bearerAuth(bearer));
        assertThat(flows.findById("main", denied, "example")).isPresent();
    }

    @Test
    void shouldAllowEditorsToStartExecutionsAndDenyViewersAndOtherNamespaces() {
        var response = client.toBlocking().exchange(POST(url("executions/{ns}/example", false), null)
            .contentType(MediaType.MULTIPART_FORM_DATA).bearerAuth(tokens.get(LocalRole.EDITOR)));
        assertThat(response.code()).isEqualTo(200);
        assertStatus(POST(url("executions/{ns}/example", false), null).contentType(MediaType.MULTIPART_FORM_DATA)
            .bearerAuth(tokens.get(LocalRole.VIEWER)), 403);
        assertStatus(POST(url("executions/{ns}/example", true), null).contentType(MediaType.MULTIPART_FORM_DATA)
            .bearerAuth(tokens.get(LocalRole.EDITOR)), 403);
    }

    @ParameterizedTest
    @ValueSource(strings = {"restart", "resume", "pause", "kill", "replay", "unqueue", "force-run"})
    void shouldCheckEveryBulkExecutionTargetBeforeEmittingAnyCommands(String action) {
        String endpoint = "/api/v1/main/executions/" + action + "/by-ids";
        for (LocalRole role : List.of(LocalRole.VIEWER, LocalRole.EDITOR)) {
            List<String> ids = List.of(ownExecution, otherExecution);
            var request = action.equals("kill") ? DELETE(endpoint, ids) : POST(endpoint, ids);
            assertStatus(request.bearerAuth(tokens.get(role)), role == LocalRole.VIEWER ? 403 : 404);
        }
        assertThat(executions.findById("main", ownExecution).orElseThrow().getState().getCurrent()).isEqualTo(State.Type.SUCCESS);
        assertThat(executions.findById("main", otherExecution).orElseThrow().getState().getCurrent()).isEqualTo(State.Type.SUCCESS);
    }

    @Test
    void shouldRejectMixedNamespaceBulkIdsBeforeAnyFlowIsChanged() {
        List<Map<String, String>> mixed = List.of(Map.of("namespace", allowed, "id", "example"), Map.of("namespace", denied, "id", "example"));
        String bearer = tokens.get(LocalRole.EDITOR);
        assertStatus(DELETE("/api/v1/main/flows/delete/by-ids", mixed).bearerAuth(bearer), 403);
        assertStatus(POST("/api/v1/main/flows/disable/by-ids", mixed).bearerAuth(bearer), 403);
        assertThat(flows.findById("main", allowed, "example")).isPresent().get().extracting(flow -> flow.isDisabled()).isEqualTo(false);
        assertThat(flows.findById("main", denied, "example")).isPresent();
        assertStatus(DELETE("/api/v1/main/executions/by-ids", List.of(ownExecution, otherExecution)).bearerAuth(bearer), 404);
        assertThat(executions.findById("main", ownExecution)).isPresent();
    }

    @Test
    void shouldRestrictBulkQueryMutationsEvenWhenTheSubmittedQueryMatchesOtherNamespaces() {
        client.toBlocking().exchange(POST("/api/v1/main/flows/disable/by-query?filters[namespace][STARTS_WITH]=rbac", Map.of())
            .bearerAuth(tokens.get(LocalRole.EDITOR)));
        assertThat(flows.findById("main", allowed, "example").orElseThrow().isDisabled()).isTrue();
        assertThat(flows.findById("main", allowed + ".child", "example").orElseThrow().isDisabled()).isTrue();
        assertThat(flows.findById("main", denied, "example").orElseThrow().isDisabled()).isFalse();
    }

    @Test
    void shouldRejectLocalAndCrossNamespaceExecutionFileReferences() {
        for (String path : List.of("file:///etc/passwd", "nsfile://" + denied + "/example.txt")) {
            for (String endpoint : List.of("file", "file/metas", "file/preview")) {
                assertStatus(GET(url("executions/{execution}/" + endpoint + "?path=" + path, false))
                    .bearerAuth(tokens.get(LocalRole.VIEWER)), 403);
            }
        }
    }

    @Test
    void shouldRejectAnInlineYamlFlowUploadedThroughAnotherNamespace() {
        String inline = "{namespace: " + denied + ", id: smuggled, tasks: []}";
        MultipartBody upload = MultipartBody.builder().addPart("fileContent", "flow.yaml", MediaType.APPLICATION_YAML_TYPE,
            inline.getBytes(StandardCharsets.UTF_8)).build();
        assertStatus(POST(url("namespaces/{ns}/files?path=/_flows/flow.yaml", false), upload)
            .contentType(MediaType.MULTIPART_FORM_DATA).bearerAuth(tokens.get(LocalRole.EDITOR)), 400);
        assertThat(flows.findById("main", denied, "smuggled")).isEmpty();
    }

    @Test
    void shouldRequireTheOwnerToAssignOrManageAdministrators() {
        Map<String, Object> input = Map.of("email", IdUtils.create() + "@example.com", "name", "Admin", "password", "Password123", "role", "ADMIN");
        assertStatus(POST("/api/v1/identity/users", input).bearerAuth(tokens.get(LocalRole.ADMIN)), 403);
        assertStatus(PUT("/api/v1/identity/users/" + viewer.id(), Map.of("name", "Viewer", "disabled", false, "role", "ADMIN"))
            .bearerAuth(tokens.get(LocalRole.ADMIN)), 403);
        String adminId = client.toBlocking().retrieve(POST("/api/v1/identity/users", input).bearerAuth(ownerToken), IdentityController.ApiUser.class).id();
        assertStatus(PUT("/api/v1/identity/users/" + adminId, Map.of("name", "Takeover", "disabled", true))
            .bearerAuth(tokens.get(LocalRole.ADMIN)), 403);
        assertStatus(PUT("/api/v1/identity/users/" + IdentityService.OWNER_ID, Map.of("name", "Takeover", "disabled", true, "role", "VIEWER"))
            .bearerAuth(ownerToken), 403);
        assertThat(client.toBlocking().exchange(GET("/api/v1/identity/users").bearerAuth(tokens.get(LocalRole.ADMIN))).code()).isEqualTo(200);
    }

    @Test
    void shouldRevokeCookieAndBearerSessionsWhenRolesOrGrantsChange() {
        String old = tokens.get(LocalRole.EDITOR);
        String another = token(editor);
        client.toBlocking().exchange(PUT("/api/v1/identity/users/" + editor.id(), Map.of("name", editor.name(), "disabled", false,
            "role", "VIEWER", "namespaces", List.of(denied))).bearerAuth(tokens.get(LocalRole.ADMIN)));
        assertStatus(GET("/api/v1/identity/me").bearerAuth(old), 401);
        assertStatus(GET("/api/v1/identity/me").cookie(io.micronaut.http.cookie.Cookie.of(IdentityService.SESSION_COOKIE, another)), 401);
        LocalUser changed = users.findById(editor.id()).orElseThrow();
        assertThat(changed.role()).isEqualTo(LocalRole.VIEWER);
        String current = token(changed);
        assertStatus(GET(url("flows/{ns}/example", false)).bearerAuth(current), 403);
        assertThat(client.toBlocking().exchange(GET(url("flows/{ns}/example", true)).bearerAuth(current)).code()).isEqualTo(200);
        assertStatus(DELETE(url("flows/{ns}/example", true)).bearerAuth(current), 403);
    }

    @Test
    void shouldDefaultNewAccountsToViewerWithoutAnyNamespaceAccess() {
        var user = client.toBlocking().retrieve(POST("/api/v1/identity/users", Map.of("name", "New viewer", "email", IdUtils.create() + "@example.com",
            "password", "Password123")).bearerAuth(tokens.get(LocalRole.ADMIN)), IdentityController.ApiUser.class);
        assertThat(user.role()).isEqualTo(LocalRole.VIEWER);
        assertThat(user.namespaces()).isEmpty();
        assertThat(user.owner()).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"company.*", "company..team", "Company.team", "company/%", "company%2eteam"})
    void shouldValidateNamespaceGrantsAtTheApiBoundary(String namespace) {
        assertStatus(PUT("/api/v1/identity/users/" + viewer.id(), Map.of("name", viewer.name(), "disabled", false, "namespaces", List.of(namespace)))
            .bearerAuth(tokens.get(LocalRole.ADMIN)), 422);
        assertThat(users.findById(viewer.id()).orElseThrow()).isEqualTo(viewer);
        assertThat(client.toBlocking().exchange(GET("/api/v1/identity/me").bearerAuth(tokens.get(LocalRole.VIEWER))).code()).isEqualTo(200);
    }

    @Test
    void shouldInvalidateSessionsForAGrantChangeEvenWhenTheRoleAndPasswordStayTheSame() {
        client.toBlocking().exchange(PUT("/api/v1/identity/users/" + editor.id(), Map.of("name", editor.name(), "disabled", false, "namespaces", List.of(denied)))
            .bearerAuth(tokens.get(LocalRole.ADMIN)));
        assertStatus(GET("/api/v1/identity/me").bearerAuth(tokens.get(LocalRole.EDITOR)), 401);
        LocalUser changed = users.findById(editor.id()).orElseThrow();
        assertThat(changed.role()).isEqualTo(editor.role());
        assertThat(changed.passwordHash()).isEqualTo(editor.passwordHash());
        assertThat(changed.namespaces()).containsExactly(denied);
        assertThat(changed.authVersion()).isNotEqualTo(editor.authVersion());
    }

    @Test
    void shouldAttributeAsynchronousExecutionNotificationsToTheAccountThatSubmittedThem() {
        var operation = client.toBlocking().retrieve(DELETE("/api/v1/main/executions/by-ids?async=true", List.of(ownExecution))
            .bearerAuth(tokens.get(LocalRole.EDITOR)), io.kestra.webserver.models.api.ApiAsyncOperationResponse.class);
        var history = client.toBlocking().retrieve(GET("/api/v1/notifications/history").bearerAuth(tokens.get(LocalRole.EDITOR)),
            NotificationController.ApiNotificationHistory.class);
        assertThat(history.notifications()).anySatisfy(notification -> {
            assertThat(notification.getReferenceId()).isEqualTo(operation.operationId());
            assertThat(notification.getUserId()).isEqualTo(editor.id());
        });
        var others = client.toBlocking().retrieve(GET("/api/v1/notifications/history").bearerAuth(tokens.get(LocalRole.VIEWER)),
            NotificationController.ApiNotificationHistory.class);
        assertThat(others.notifications()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"/set-disabled", "/backfill/pause", "/backfill/unpause", "/backfill/delete"})
    void shouldCheckNamespaceAndRoleForTriggerBodies(String path) {
        for (LocalRole role : List.of(LocalRole.EDITOR, LocalRole.VIEWER)) {
            var target = Map.of("namespace", denied, "flowId", "example", "triggerId", "schedule", "disabled", true);
            var request = path.endsWith("delete") ? POST("/api/v1/main/triggers" + path, target) : PUT("/api/v1/main/triggers" + path, target);
            assertStatus(request.bearerAuth(tokens.get(role)), 403);
        }
    }

    @Test
    void shouldIsolateNotificationsBetweenAccountsAndTheirReadActions() {
        Notification mine = notification(viewer.id(), "Mine");
        Notification others = notification(editor.id(), "Other user's notification");
        String bearer = tokens.get(LocalRole.VIEWER);
        String history = client.toBlocking().retrieve(GET("/api/v1/notifications/history").bearerAuth(bearer));
        assertThat(history).contains(mine.getId()).doesNotContain(others.getId());
        client.toBlocking().exchange(POST("/api/v1/notifications/" + others.getId() + "/read", Map.of()).bearerAuth(bearer));
        assertThat(client.toBlocking().retrieve(GET("/api/v1/notifications/unread-count").bearerAuth(tokens.get(LocalRole.EDITOR)), Long.class)).isEqualTo(1L);
        client.toBlocking().exchange(POST("/api/v1/notifications/" + mine.getId() + "/read", Map.of()).bearerAuth(bearer));
        assertThat(client.toBlocking().retrieve(GET("/api/v1/notifications/unread-count").bearerAuth(bearer), Long.class)).isZero();
        assertThat(client.toBlocking().retrieve(GET("/api/v1/notifications/unread-count").bearerAuth(tokens.get(LocalRole.EDITOR)), Long.class)).isEqualTo(1L);
    }

    @Test
    void shouldFilterMcpDiscoveryAndRecheckACachedHandlerAfterRoleRevocation() {
        String server = IdUtils.create();
        for (String namespace : List.of(allowed, denied)) {
            String toolName = namespace.equals(allowed) ? "allowed-tool" : "denied-tool";
            flows.create(GenericFlow.fromYaml("main", source(namespace, "mcp-tool") + "triggers:\n  - id: mcp\n    type: io.kestra.plugin.core.trigger.McpToolTrigger\n    mcpServer: " + server + "\n    toolName: " + toolName + "\n"));
        }
        var context = KestraMcpTransportContext.builder().tenantId("main").serverId(server).userId(editor.id()).build();
        var tools = mcpTools.view(context).tools();
        assertThat(tools).extracting(tool -> tool.tool().name()).containsExactly("allowed-tool");
        assertThat(mcpTools.view(context.toBuilder().userId(viewer.id()).build()).tools()).isEmpty();
        assertThat(mcpTools.view(context.toBuilder().userId(null).build()).tools()).isEmpty();
        var deniedCalls = new AuditQuery(null, null, editor.id(), null, AuditEvent.Category.ACCESS,
            AuditEvent.Action.EXECUTE, AuditEvent.Resource.FLOW, "mcp-tool", AuditEvent.Outcome.DENIED);
        assertThat(audit.find("main", deniedCalls, 1, 25)).isEmpty();

        identity.updateUser(users.findById(IdentityService.OWNER_ID).orElseThrow(), editor.id(), editor.name(), false, null, LocalRole.VIEWER, List.of(allowed));
        McpAsyncServerExchange exchange = org.mockito.Mockito.mock(McpAsyncServerExchange.class);
        org.mockito.Mockito.when(exchange.transportContext()).thenReturn(context);
        var result = tools.getFirst().callHandler().apply(exchange, new McpSchema.CallToolRequest("allowed-tool", Map.of())).block();
        assertThat(result).isNotNull();
        assertThat(result.isError()).isTrue();
        assertThat(result.content().toString()).contains("Not permitted");
        assertThat(audit.find("main", deniedCalls, 1, 25)).hasSize(1).allSatisfy(event -> assertThat(event.namespace()).isEqualTo(allowed));
        assertThat(mcpTools.view(context).tools()).isEmpty();
        assertThat(audit.find("main", deniedCalls, 1, 25)).hasSize(1);
    }

    @ParameterizedTest
    @EnumSource(LocalRole.class)
    void shouldReturnLatestExecutionSummariesOnlyWithinTheCallersNamespaceScope(LocalRole role) {
        var targets = List.of(Map.of("namespace", allowed, "id", "example"), Map.of("namespace", allowed + ".child", "id", "example"),
            Map.of("namespace", denied, "id", "example"));
        var result = latest(targets, tokens.get(role));
        assertThat(result).extracting(ExecutionController.LastExecutionResponse::namespace)
            .containsExactlyInAnyOrderElementsOf(LocalRole.ADMIN == role ? List.of(allowed, allowed + ".child", denied) : List.of(allowed, allowed + ".child"));
        assertThat(result).allSatisfy(value -> {
            assertThat(value.flowId()).isEqualTo("example");
            assertThat(value.status()).isEqualTo(State.Type.SUCCESS);
            assertThat(value.startDate()).isNotNull();
        });
    }

    @ParameterizedTest
    @EnumSource(value = LocalRole.class, names = {"EDITOR", "VIEWER"})
    void shouldScopeAnEmptyLatestExecutionQueryInsteadOfDisclosingAllNamespaces(LocalRole role) {
        assertThat(latest(List.of(), tokens.get(role))).extracting(ExecutionController.LastExecutionResponse::namespace)
            .containsExactlyInAnyOrder(allowed, allowed + ".child");
    }

    @ParameterizedTest
    @EnumSource(value = LocalRole.class, names = {"EDITOR", "VIEWER"})
    void shouldHideForeignAndMissingLatestExecutionTargets(LocalRole role) {
        assertThat(latest(List.of(Map.of("namespace", denied, "id", "example"), Map.of("namespace", allowed, "id", "missing"),
            Map.of("namespace", allowed + ".missing", "id", "example")), tokens.get(role))).isEmpty();
    }

    @ParameterizedTest
    @EnumSource(value = LocalRole.class, names = {"EDITOR", "VIEWER"})
    void shouldRecheckLatestExecutionAccessAfterGrantRevocation(LocalRole role) {
        LocalUser user = LocalRole.VIEWER == role ? viewer : editor;
        LocalUser updated = identity.updateUser(users.findById(IdentityService.OWNER_ID).orElseThrow(), user.id(), user.name(), false, null, role, List.of());
        assertStatus(POST("/api/v1/main/executions/latest", List.of()).bearerAuth(tokens.get(role)), 401);
        assertThat(latest(List.of(), token(updated))).isEmpty();
    }

    @ParameterizedTest
    @EnumSource(value = LocalRole.class, names = {"EDITOR", "VIEWER"})
    void shouldNotAuditLatestExecutionLookupsAsMutatingOperations(LocalRole role) {
        LocalUser user = LocalRole.VIEWER == role ? viewer : editor;
        var query = new AuditQuery(null, null, user.id(), null, AuditEvent.Category.OPERATION,
            null, AuditEvent.Resource.EXECUTION, null, null);
        long before = audit.find("main", query, 1, 25).getTotal();
        assertThat(latest(List.of(Map.of("namespace", allowed, "id", "example")), tokens.get(role))).hasSize(1);
        assertThat(audit.find("main", query, 1, 25).getTotal()).isEqualTo(before);
    }

    @Test
    void shouldRequireAuthenticationForLatestExecutionQueries() {
        assertStatus(POST("/api/v1/main/executions/latest", List.of()), 401);
    }

    private List<ExecutionController.LastExecutionResponse> latest(List<Map<String, String>> targets, String bearer) {
        return client.toBlocking().retrieve(POST("/api/v1/main/executions/latest", targets).bearerAuth(bearer),
            Argument.listOf(ExecutionController.LastExecutionResponse.class));
    }

    @ParameterizedTest
    @MethodSource("scopedWriters")
    void shouldApplyBulkLabelsToEveryAllowedExecutionAndKeepOtherNamespacesUntouched(LocalRole role, boolean global) {
        String bearer = token(account(role, global ? List.of("*") : List.of(allowed)));
        String child = fixture(allowed + ".nested");
        var label = new Label("review-regression", IdUtils.create());
        var response = client.toBlocking().exchange(POST("/api/v1/main/executions/labels/by-ids",
            new ExecutionController.SetLabelsByIdsRequest(List.of(ownExecution, child), List.of(label))).bearerAuth(bearer),
            io.kestra.webserver.models.api.ApiAsyncOperationResponse.class);
        assertThat(response.code()).isEqualTo(202);
        assertThat(response.body().totalItems()).isEqualTo(2);
        assertThat(response.body().operationId()).isNotBlank();
        await().atMost(Duration.ofSeconds(10)).untilAsserted(() -> {
            for (String id : List.of(ownExecution, child)) assertThat(executions.findById("main", id).orElseThrow().getLabels()).contains(label);
        });
        assertThat(executions.findById("main", otherExecution).orElseThrow().getLabels()).doesNotContain(label);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void shouldRejectTheEntireBulkLabelRequestWhenAnyExecutionIsOutsideTheEditorsScope(boolean foreignFirst) {
        var ids = foreignFirst ? List.of(otherExecution, ownExecution) : List.of(ownExecution, otherExecution);
        var label = new Label("must-not-apply", "denied");
        assertStatus(POST("/api/v1/main/executions/labels/by-ids", new ExecutionController.SetLabelsByIdsRequest(ids, List.of(label)))
            .bearerAuth(tokens.get(LocalRole.EDITOR)), 404);
        assertThat(executions.findById("main", ownExecution).orElseThrow().getLabels()).doesNotContain(label);
        assertThat(executions.findById("main", otherExecution).orElseThrow().getLabels()).doesNotContain(label);
    }

    @ParameterizedTest
    @ValueSource(strings = {"own", "empty", "foreign"})
    void shouldRejectViewerBulkLabelsEvenWithGlobalNamespaceGrants(String targets) {
        String bearer = token(account(LocalRole.VIEWER, List.of("*")));
        var ids = targets.equals("empty") ? List.<String>of() : List.of(targets.equals("foreign") ? otherExecution : ownExecution);
        assertStatus(POST("/api/v1/main/executions/labels/by-ids", new ExecutionController.SetLabelsByIdsRequest(ids, List.of(new Label("denied", "value"))))
            .bearerAuth(bearer), 403);
    }

    @ParameterizedTest
    @ValueSource(strings = {"missing", "blank", "null", "no-ids"})
    void shouldRejectMissingOrMalformedBulkLabelTargetsWithoutUpdatingValidExecutions(String invalid) {
        var ids = new java.util.ArrayList<String>();
        ids.add(ownExecution);
        ids.add(invalid.equals("missing") ? "not-an-execution" : invalid.equals("blank") ? " " : null);
        var request = new ExecutionController.SetLabelsByIdsRequest(invalid.equals("no-ids") ? null : ids, List.of(new Label("denied", "value")));
        assertStatus(POST("/api/v1/main/executions/labels/by-ids", request).bearerAuth(tokens.get(LocalRole.EDITOR)), invalid.equals("missing") ? 404 : 422);
        assertThat(executions.findById("main", ownExecution).orElseThrow().getLabels()).doesNotContain(new Label("denied", "value"));
    }

    @ParameterizedTest
    @MethodSource("scopedWriters")
    void shouldAllowFlowLogDeletionOnlyForTheRequestedFlow(LocalRole role, boolean global) {
        String bearer = token(account(role, global ? List.of("*") : List.of(allowed)));
        assertThat(logs.findByExecutionId("main", ownExecution, org.slf4j.event.Level.TRACE)).isNotEmpty();
        assertThat(client.toBlocking().exchange(DELETE(url("logs/{ns}/example", false)).bearerAuth(bearer)).code()).isEqualTo(200);
        assertThat(logs.findByExecutionId("main", ownExecution, org.slf4j.event.Level.TRACE)).isEmpty();
        assertThat(logs.findByExecutionId("main", otherExecution, org.slf4j.event.Level.TRACE)).isNotEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"viewer", "viewer-global", "editor-foreign", "editor-no-grants"})
    void shouldDenyUnauthorizedFlowLogDeletionWithoutDeletingAnyLogs(String deniedCase) {
        String bearer = switch (deniedCase) {
            case "viewer-global" -> token(account(LocalRole.VIEWER, List.of("*")));
            case "editor-no-grants" -> token(account(LocalRole.EDITOR, List.of()));
            case "viewer" -> tokens.get(LocalRole.VIEWER);
            default -> tokens.get(LocalRole.EDITOR);
        };
        assertStatus(DELETE(url("logs/{ns}/example", deniedCase.equals("editor-foreign"))).bearerAuth(bearer), 403);
        assertThat(logs.findByExecutionId("main", ownExecution, org.slf4j.event.Level.TRACE)).isNotEmpty();
        assertThat(logs.findByExecutionId("main", otherExecution, org.slf4j.event.Level.TRACE)).isNotEmpty();
    }

    @ParameterizedTest
    @EnumSource(LocalRole.class)
    void shouldAllowFlowExecutionHistoryWithinTheGrantedSubtree(LocalRole role) {
        for (String namespace : List.of(allowed, allowed + ".child")) {
            String result = client.toBlocking().retrieve(GET("/api/v1/main/executions?namespace=" + namespace + "&flowId=example&size=1")
                .bearerAuth(tokens.get(role)));
            assertThat(result).contains(namespace, "\"total\":1").doesNotContain(denied, otherExecution);
        }
    }

    @ParameterizedTest
    @EnumSource(value = LocalRole.class, names = {"VIEWER", "EDITOR"})
    void shouldRejectExecutionHistoryOutsideTheCallersNamespace(LocalRole role) {
        assertStatus(GET("/api/v1/main/executions?namespace=" + denied + "&flowId=example").bearerAuth(tokens.get(role)), 403);
        String bearer = token(account(role, List.of()));
        assertStatus(GET("/api/v1/main/executions?namespace=" + allowed + "&flowId=example").bearerAuth(bearer), 403);
    }

    @ParameterizedTest
    @ValueSource(strings = {"labels", "logs", "history"})
    void shouldRecheckSessionsAfterPermissionRevocationOnNewlyClassifiedRoutes(String endpoint) {
        identity.updateUser(users.findById(IdentityService.OWNER_ID).orElseThrow(), editor.id(), editor.name(), false, null, LocalRole.VIEWER, List.of(denied));
        var request = switch (endpoint) {
            case "labels" -> POST("/api/v1/main/executions/labels/by-ids", new ExecutionController.SetLabelsByIdsRequest(List.of(ownExecution), List.of(new Label("denied", "value"))));
            case "logs" -> DELETE(url("logs/{ns}/example", false));
            default -> GET("/api/v1/main/executions?namespace=" + allowed + "&flowId=example");
        };
        assertStatus(request.bearerAuth(tokens.get(LocalRole.EDITOR)), 401);
    }

    static Stream<Arguments> scopedWriters() {
        return Stream.of(Arguments.of(LocalRole.EDITOR, false), Arguments.of(LocalRole.EDITOR, true), Arguments.of(LocalRole.ADMIN, true));
    }

    private Notification notification(String userId, String title) {
        return notifications.create(Notification.builder().id(IdUtils.create()).userId(userId).tenantId("main").title(title).read(false)
            .createdDate(Instant.now()).updatedDate(Instant.now()).build());
    }

    private LocalUser account(LocalRole role, List<String> grants) {
        String id = IdUtils.create();
        LocalUser user = new LocalUser(id, id.toLowerCase() + "@example.com", "RBAC account", "salt", "hash", IdUtils.create(), false, false,
            Instant.ofEpochMilli(Instant.now().toEpochMilli()), role, grants);
        assertThat(users.create(user)).isTrue();
        return user;
    }

    private String token(LocalUser user) {
        String token = Hashing.sha256Hex(IdUtils.create()).substring(0, 43);
        users.createSession(new LocalSession(Hashing.sha256Hex(token), user.id(), user.authVersion(), Instant.now().plusSeconds(3600)));
        return token;
    }

    private String fixture(String namespace) {
        var flow = flows.create(GenericFlow.fromYaml("main", source(namespace, "example")));
        var execution = executions.save(Execution.builder().id(IdUtils.create()).tenantId("main").namespace(namespace).flowId("example")
            .flowRevision(flow.getRevision()).labels(List.of()).state(new State().withState(State.Type.SUCCESS)).build());
        logs.save(LogEntry.builder().tenantId("main").namespace(namespace).flowId("example").executionId(execution.getId())
            .timestamp(Instant.now()).level(org.slf4j.event.Level.INFO).message(namespace).thread("rbac-test").build());
        return execution.getId();
    }

    private static String source(String namespace, String id) {
        return "id: %s\nnamespace: %s\ntasks:\n  - id: log\n    type: io.kestra.plugin.core.log.Log\n    message: hello\n".formatted(id, namespace);
    }

    private String url(String path, boolean outside) {
        return "/api/v1/main/" + path.replace("{ns}", outside ? denied : allowed).replace("{execution}", outside ? otherExecution : ownExecution);
    }

    private void assertStatus(HttpRequest<?> request, int status) {
        assertThatThrownBy(() -> client.toBlocking().exchange(request)).isInstanceOfSatisfying(HttpClientResponseException.class,
            error -> assertThat(error.getStatus().getCode()).isEqualTo(status));
    }
}
