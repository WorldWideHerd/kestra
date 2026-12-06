package io.kestra.webserver.services.identity;

import java.time.Instant;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;

import io.kestra.core.identity.IdentityRepository;
import io.kestra.core.identity.LocalRole;
import io.kestra.core.identity.LocalUser;
import io.kestra.core.models.executions.Execution;
import io.kestra.core.repositories.ExecutionRepositoryInterface;
import io.kestra.core.tenant.TenantService;
import io.kestra.webserver.controllers.api.ExecutionController.SetLabelsByIdsRequest;

import io.micronaut.aop.MethodInvocationContext;
import io.micronaut.core.propagation.PropagatedContext;
import io.micronaut.http.exceptions.HttpStatusException;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class IdentityExecutionPermissionTest {
    @ParameterizedTest(name = "{0}, {1}, DTO={2}")
    @MethodSource("targets")
    @SuppressWarnings("unchecked")
    void shouldAuthorizeEveryBulkTargetBeforeProceeding(LocalRole role, String scenario, boolean dto, List<String> ids, int status) {
        var users = mock(IdentityRepository.class);
        var user = new LocalUser("u", "u@example.com", "User", "salt", "hash", "v", false, false, Instant.EPOCH, role,
            scenario.equals("no-grants") ? List.of() : List.of("company.team"));
        when(users.findById(user.id())).thenReturn(Optional.of(user));
        var executions = mock(ExecutionRepositoryInterface.class);
        when(executions.findById("main", "own")).thenReturn(Optional.of(Execution.builder().id("own").namespace("company.team").build()));
        when(executions.findById("main", "child")).thenReturn(Optional.of(Execution.builder().id("child").namespace("company.team.child").build()));
        when(executions.findById("main", "foreign")).thenReturn(Optional.empty());
        var tenants = mock(TenantService.class);
        when(tenants.resolveTenant()).thenReturn("main");
        var interceptor = new IdentityPermissionInterceptor(Optional.of(new IdentityAuthorizationService(users)), executions, tenants);
        MethodInvocationContext<Object, Object> context = mock(MethodInvocationContext.class);
        when(context.enumValue(IdentityPermission.class, IdentityPermission.Scope.class)).thenReturn(Optional.of(IdentityPermission.Scope.EXECUTION_IDS));
        when(context.enumValue(IdentityPermission.class, "action", IdentityPermission.Action.class)).thenReturn(Optional.of(IdentityPermission.Action.WRITE));
        when(context.stringValue(IdentityPermission.class, "body")).thenReturn(Optional.of("setLabelsByIds"));
        Map<String, Object> arguments = new HashMap<>();
        arguments.put(dto ? "setLabelsByIds" : "executionsId", dto ? new SetLabelsByIdsRequest(ids, List.of()) : ids);
        when(context.getParameterValueMap()).thenReturn(arguments);
        when(context.proceed()).thenReturn("applied");
        try (var ignored = PropagatedContext.getOrEmpty().plus(new IdentityContext(user.id())).propagate()) {
            if (status == 200) {
                assertThat(interceptor.intercept(context)).isEqualTo("applied");
                verify(context).proceed();
            } else {
                assertThatThrownBy(() -> interceptor.intercept(context)).isInstanceOfSatisfying(HttpStatusException.class,
                    failure -> assertThat(failure.getStatus().getCode()).isEqualTo(status));
                verify(context, never()).proceed();
            }
        }
    }

    static Stream<Arguments> targets() {
        Map<String, List<String>> cases = new java.util.LinkedHashMap<>();
        cases.put("own", List.of("own"));
        cases.put("subtree", List.of("own", "child"));
        cases.put("foreign-first", List.of("foreign", "own"));
        cases.put("foreign-last", List.of("own", "foreign"));
        cases.put("missing", List.of("own", "missing"));
        cases.put("null-item", Arrays.asList("own", null));
        cases.put("blank-item", List.of("own", " "));
        cases.put("empty", List.of());
        cases.put("no-grants", List.of());
        cases.put("null-list", null);
        return cases.entrySet().stream().flatMap(entry -> Stream.of(false, true).flatMap(dto -> Stream.of(LocalRole.values()).map(role -> {
            int status = role == LocalRole.ADMIN ? 200 : role == LocalRole.VIEWER || entry.getKey().equals("no-grants") ? 403 : switch (entry.getKey()) {
                case "foreign-first", "foreign-last", "missing" -> 404;
                case "null-item", "blank-item", "null-list" -> 400;
                default -> 200;
            };
            return Arguments.of(role, entry.getKey(), dto, entry.getValue(), status);
        })));
    }
}
