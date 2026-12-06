package io.kestra.webserver.services.audit;

import java.util.Map;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.kestra.core.audit.AuditContext;
import io.kestra.core.audit.AuditEvent;
import io.kestra.core.audit.AuditRepository;
import io.kestra.core.audit.AuditService;
import io.kestra.core.identity.LocalRole;
import io.kestra.core.identity.LocalUser;
import io.kestra.webserver.controllers.api.*;
import io.kestra.webserver.services.identity.IdentityService;
import io.kestra.webserver.services.identity.ServiceAccountService;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.micronaut.http.HttpMethod;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.web.router.RouteAttributes;
import io.micronaut.web.router.RouteMatchUtils;
import io.micronaut.web.router.UriRouteInfo;
import io.micronaut.web.router.UriRouteMatch;
import io.micronaut.http.uri.UriMatchTemplate;
import org.mockito.ArgumentCaptor;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.*;

class AuditHttpRecorderTest {
    private final AuditRepository repository = mock(AuditRepository.class);
    private final AuditHttpRecorder recorder = new AuditHttpRecorder(new AuditService(repository, new SimpleMeterRegistry()), "/console");

    @ParameterizedTest
    @CsvSource({"POST,200,SUCCESS", "PUT,204,SUCCESS", "PATCH,202,ACCEPTED", "DELETE,400,FAILURE", "POST,409,FAILURE", "POST,422,FAILURE", "POST,429,FAILURE", "POST,500,FAILURE", "GET,401,DENIED", "GET,403,DENIED", "PUT,403,DENIED"})
    void distinguishesActualHttpOutcomes(String method, int status, AuditEvent.Outcome outcome) {
        recorder.record(request(HttpMethod.valueOf(method), FlowController.class, "updateFlow"), null, status);
        AuditEvent event = captured();
        assertThat(event.outcome()).isEqualTo(outcome);
        assertThat(event.status()).isEqualTo(status);
        assertThat(event.category()).isEqualTo(status == 401 || status == 403 ? AuditEvent.Category.ACCESS : AuditEvent.Category.OPERATION);
    }

    @ParameterizedTest
    @ValueSource(strings = {"GET", "HEAD", "OPTIONS"})
    void doesNotLogSuccessfulReads(String method) {
        recorder.record(request(HttpMethod.valueOf(method), AuditLogController.class, "search"), null, 200);
        verifyNoInteractions(repository);
    }

    @ParameterizedTest
    @MethodSource("resources")
    void identifiesResourceWithoutReadingPayload(Class<?> controller, AuditEvent.Resource resource) {
        var request = request(HttpMethod.PUT, controller, "mutation");
        request.setAttribute(IdentityService.USER_ATTRIBUTE, new LocalUser("actor", "private-email", "private-name", "salt", "hash", "version", false, false, java.time.Instant.EPOCH, LocalRole.ADMIN, java.util.List.of("*")));
        recorder.record(request, HttpResponse.ok(Map.of("password", "response-secret")), 200);
        AuditEvent event = captured();
        assertThat(event.resource()).isEqualTo(resource);
        assertThat(event.userId()).isEqualTo("actor");
        assertThat(event.requestId()).isEqualTo("server-request");
        assertThat(event.operation()).isEqualTo(controller.getSimpleName() + ".mutation");
        assertThat(event.namespace()).isEqualTo("team");
        assertThat(event.accountChange()).isNull();
    }

    @ParameterizedTest
    @CsvSource({"login,LOGIN,200,SUCCESS", "login,LOGIN,401,DENIED", "login,LOGIN,429,FAILURE", "logout,LOGOUT,204,SUCCESS"})
    void authenticationOutcomesHaveTheirOwnCategory(String method, AuditEvent.Action action, int status, AuditEvent.Outcome outcome) {
        recorder.record(request(HttpMethod.POST, MiscController.class, method), null, status);
        AuditEvent event = captured();
        assertThat(event.category()).isEqualTo(AuditEvent.Category.AUTHENTICATION);
        assertThat(event.action()).isEqualTo(action);
        assertThat(event.outcome()).isEqualTo(outcome);
    }

    @Test
    void ignoresNonApiTrafficAndNeverIncludesUnknownPaths() {
        recorder.record(HttpRequest.POST("/console/login?token=secret", "password"), null, 403);
        verifyNoInteractions(repository);
        recorder.record(HttpRequest.POST("/console/api/v1/not-found/token-secret?token=query-secret", "password"), null, 404);
        assertThat(captured().operation()).isEqualTo("unmatched.request");
    }

    @Test
    void mcpTransportSuccessMeansAcceptedRatherThanSuccessfulToolExecution() {
        recorder.record(request(HttpMethod.POST, McpToolController.class, "handleRequest"), HttpResponse.ok("tool failed"), 200);
        assertThat(captured().outcome()).isEqualTo(AuditEvent.Outcome.ACCEPTED);
    }

    @ParameterizedTest
    @CsvSource({
        "GET,tokens,401,DENIED", "GET,tokens,403,DENIED",
        "POST,issue,201,SUCCESS", "POST,issue,401,DENIED", "POST,issue,403,DENIED", "POST,issue,422,FAILURE", "POST,issue,500,FAILURE",
        "POST,rotate,201,SUCCESS", "POST,rotate,401,DENIED", "POST,rotate,403,DENIED", "POST,rotate,409,FAILURE", "POST,rotate,500,FAILURE",
        "DELETE,revoke,204,SUCCESS", "DELETE,revoke,401,DENIED", "DELETE,revoke,403,DENIED", "DELETE,revoke,404,FAILURE", "DELETE,revoke,500,FAILURE"
    })
    void shouldIdentifyTokenResourcesAndTargetsForEveryRecordedOutcome(String method, String operation, int status, AuditEvent.Outcome outcome) {
        boolean individual = operation.equals("rotate") || operation.equals("revoke");
        var request = request(HttpMethod.valueOf(method), ServiceAccountController.class, operation,
            "/console/api/v1/identity/service-accounts/{id}/api-tokens" + (individual ? "/{tokenId}" : ""),
            individual ? Map.of("id", "service-account", "tokenId", "target-token") : Map.of("id", "service-account"));

        recorder.record(request, null, status);

        AuditEvent event = captured();
        assertThat(event.resource()).isEqualTo(AuditEvent.Resource.API_TOKEN);
        assertThat(event.resourceId()).isEqualTo(individual ? "target-token" : null);
        assertThat(event.operation()).isEqualTo("ServiceAccountController." + operation);
        assertThat(event.outcome()).isEqualTo(outcome);
        assertThat(event.category()).isEqualTo(status == 401 || status == 403 ? AuditEvent.Category.ACCESS : AuditEvent.Category.OPERATION);
    }

    @ParameterizedTest
    @CsvSource({"POST,create,201", "PUT,update,409", "DELETE,delete,409", "GET,get,403", "GET,list,401"})
    void shouldKeepAccountManagementAuditsSeparateFromTokenAudits(String method, String operation, int status) {
        var request = request(HttpMethod.valueOf(method), ServiceAccountController.class, operation);
        recorder.record(request, null, status);
        assertThat(captured()).satisfies(event -> {
            assertThat(event.resource()).isEqualTo(AuditEvent.Resource.SERVICE_ACCOUNT);
            assertThat(event.resourceId()).isEqualTo("id");
        });
    }

    @Test
    void shouldPreserveTheOriginalTokenRouteAndCallingCredentialOnDenial() {
        var request = request(HttpMethod.DELETE, ServiceAccountController.class, "revoke",
            "/console/api/v1/identity/service-accounts/{id}/api-tokens/{tokenId}", Map.of("id", "service-account", "tokenId", "target-token"));
        request.setAttribute(ServiceAccountService.TOKEN_ATTRIBUTE, "calling-token");
        recorder.prepare(request);
        RouteAttributes.setRouteMatch(request, RouteMatchUtils.findRouteMatch(request(HttpMethod.POST, MiscController.class, "error")).orElseThrow());

        recorder.record(request, null, 403);

        assertThat(captured()).satisfies(event -> {
            assertThat(event.resource()).isEqualTo(AuditEvent.Resource.API_TOKEN);
            assertThat(event.resourceId()).isEqualTo("target-token");
            assertThat(event.credentialId()).isEqualTo("calling-token");
            assertThat(event.operation()).isEqualTo("ServiceAccountController.revoke");
        });
    }

    private MutableHttpRequest<?> request(HttpMethod method, Class<?> controller, String name) {
        return request(method, controller, name, "/console/api/v1/{tenant}/resource/{namespace}/{id}",
            Map.of("namespace", "team", "id", "id", "executionId", "execution", "key", "key", "triggerId", "trigger"));
    }

    private MutableHttpRequest<?> request(HttpMethod method, Class<?> controller, String name, String template, Map<String, Object> variables) {
        UriRouteInfo<?, ?> info = mock(UriRouteInfo.class);
        when(info.getUriMatchTemplate()).thenReturn(UriMatchTemplate.of(template));
        UriRouteMatch<?, ?> route = mock(UriRouteMatch.class);
        when(route.getRouteInfo()).thenAnswer(_ -> info);
        when(route.getDeclaringType()).thenAnswer(_ -> controller);
        when(route.getMethodName()).thenReturn(name);
        when(route.getVariableValues()).thenReturn(variables);
        MutableHttpRequest<?> request = HttpRequest.create(method, "/console/api/v1/resource/team/id?password=QuerySecret1")
            .body(Map.of("password", "BodySecret1")).header("Authorization", "Bearer TokenSecret1");
        request.setAttribute(AuditContext.REQUEST_ID, "server-request");
        RouteAttributes.setRouteMatch(request, route);
        return request;
    }

    private AuditEvent captured() {
        var captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(repository).append(captor.capture());
        return captor.getValue();
    }

    static Stream<Arguments> resources() {
        return Stream.of(Arguments.of(IdentityController.class, AuditEvent.Resource.ACCOUNT), Arguments.of(FlowController.class, AuditEvent.Resource.FLOW),
            Arguments.of(ExecutionController.class, AuditEvent.Resource.EXECUTION), Arguments.of(NamespaceFileController.class, AuditEvent.Resource.NAMESPACE_FILE),
            Arguments.of(KVController.class, AuditEvent.Resource.KV), Arguments.of(TriggerController.class, AuditEvent.Resource.TRIGGER),
            Arguments.of(McpServerController.class, AuditEvent.Resource.MCP_SERVER), Arguments.of(PluginController.class, AuditEvent.Resource.PLUGIN),
            Arguments.of(AuditLogController.class, AuditEvent.Resource.AUDIT_LOG));
    }
}
