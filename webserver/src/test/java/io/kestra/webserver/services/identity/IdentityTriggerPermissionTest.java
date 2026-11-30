package io.kestra.webserver.services.identity;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import io.kestra.core.identity.IdentityRepository;
import io.kestra.core.identity.LocalRole;
import io.kestra.core.identity.LocalUser;
import io.kestra.core.repositories.ExecutionRepositoryInterface;
import io.kestra.core.tenant.TenantService;
import io.kestra.webserver.controllers.api.TriggerController.ApiCreateBackfillRequest;
import io.kestra.webserver.controllers.api.TriggerController.ApiDisableTriggerRequest;
import io.kestra.webserver.controllers.api.TriggerController.ApiTriggerId;
import io.kestra.webserver.controllers.api.TriggerController.SetDisabledRequest;

import io.micronaut.aop.MethodInvocationContext;
import io.micronaut.core.propagation.PropagatedContext;
import io.micronaut.http.exceptions.HttpStatusException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class IdentityTriggerPermissionTest {
    @ParameterizedTest(name = "{0}, {1}")
    @MethodSource("requests")
    @SuppressWarnings("unchecked")
    void shouldValidateAllTriggerBodyTargetsBeforeInvokingTheController(LocalRole role, String name, Object body, boolean targetAllowed) {
        IdentityRepository repository = mock(IdentityRepository.class);
        var policy = new IdentityAuthorizationService(repository);
        LocalUser user = new LocalUser("u", "u@example.com", "User", "salt", "hash", "v", false, false, Instant.EPOCH, role, List.of("company.team"));
        when(repository.findById("u")).thenReturn(Optional.of(user));
        var interceptor = new IdentityPermissionInterceptor(Optional.of(policy), mock(ExecutionRepositoryInterface.class), mock(TenantService.class));
        MethodInvocationContext<Object, Object> context = mock(MethodInvocationContext.class);
        when(context.enumValue(IdentityPermission.class, IdentityPermission.Scope.class)).thenReturn(Optional.of(IdentityPermission.Scope.TRIGGER_BODY));
        when(context.enumValue(IdentityPermission.class, "action", IdentityPermission.Action.class)).thenReturn(Optional.of(IdentityPermission.Action.WRITE));
        when(context.stringValue(IdentityPermission.class, "body")).thenReturn(Optional.of("request"));
        when(context.getParameterValueMap()).thenReturn(Map.of("request", body));
        when(context.proceed()).thenReturn("applied");
        try (var ignored = PropagatedContext.getOrEmpty().plus(new IdentityContext("u")).propagate()) {
            if (role == LocalRole.EDITOR && targetAllowed) {
                assertThat(interceptor.intercept(context)).isEqualTo("applied");
                verify(context).proceed();
            } else {
                assertThatThrownBy(() -> interceptor.intercept(context)).isInstanceOfSatisfying(HttpStatusException.class,
                    error -> assertThat(error.getStatus().getCode()).isEqualTo(403));
                verify(context, never()).proceed();
            }
        }
    }

    static Stream<Arguments> requests() {
        ApiTriggerId own = new ApiTriggerId("company.team", "flow", "trigger");
        ApiTriggerId child = new ApiTriggerId("company.team.child", "flow", "trigger");
        ApiTriggerId outside = new ApiTriggerId("company.team2", "flow", "trigger");
        List<BodyCase> cases = List.of(
            new BodyCase("single", own, true),
            new BodyCase("child", child, true),
            new BodyCase("sibling", outside, false),
            new BodyCase("null namespace", new ApiTriggerId(null, "flow", "trigger"), false),
            new BodyCase("disable", new ApiDisableTriggerRequest("company.team", "flow", "trigger", true), true),
            new BodyCase("disable sibling", new ApiDisableTriggerRequest("company.team2", "flow", "trigger", true), false),
            new BodyCase("backfill", new ApiCreateBackfillRequest("company.team", "flow", "trigger", null), true),
            new BodyCase("backfill sibling", new ApiCreateBackfillRequest("company.team2", "flow", "trigger", null), false),
            new BodyCase("bulk", List.of(own, child), true),
            new BodyCase("mixed bulk", List.of(own, outside), false),
            new BodyCase("bulk disabled", new SetDisabledRequest(List.of(own, child), true), true),
            new BodyCase("mixed bulk disabled", new SetDisabledRequest(List.of(own, outside), true), false),
            new BodyCase("empty", List.of(), false),
            new BodyCase("null member", Arrays.asList(own, null), false),
            new BodyCase("unknown body", "unknown", false)
        );
        return Stream.of(LocalRole.EDITOR, LocalRole.VIEWER).flatMap(role -> cases.stream()
            .map(body -> Arguments.of(role, body.name(), body.body(), body.allowed())));
    }

    private record BodyCase(String name, Object body, boolean allowed) {
    }
}
