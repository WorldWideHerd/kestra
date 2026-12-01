package io.kestra.core.audit;

import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import io.kestra.core.events.Actor;
import io.kestra.core.events.CrudEvent;
import io.kestra.core.events.CrudEventType;
import io.kestra.core.models.executions.Execution;
import io.kestra.core.models.flows.FlowInterface;
import io.kestra.core.mcp.models.McpServer;

import io.micronaut.core.propagation.PropagatedContext;
import io.micronaut.http.HttpRequest;

import static org.mockito.Mockito.*;

class AuditCrudEventListenerTest {
    private final AuditService audit = mock(AuditService.class);
    private final AuditCrudEventListener listener = new AuditCrudEventListener(audit);

    @ParameterizedTest
    @MethodSource("mutations")
    void recordsOnlyResourceReferencesAndCapturedActor(CrudEventType type, boolean flowModel) {
        Object model;
        if (flowModel) {
            FlowInterface flow = mock(FlowInterface.class);
            when(flow.getTenantId()).thenReturn("tenant");
            when(flow.getNamespace()).thenReturn("team");
            when(flow.getId()).thenReturn("id");
            model = flow;
        } else {
            model = Execution.builder().tenantId("tenant").namespace("team").id("id").inputs(java.util.Map.of("password", "secret")).build();
        }
        Actor actor = new Actor("user", "127.0.0.1", "private");
        CrudEvent<?> event;
        try (var ignored = PropagatedContext.getOrEmpty().plus(actor).propagate()) {
            var request = HttpRequest.GET("/private?token=secret").setAttribute(AuditContext.REQUEST_ID, "request");
            event = new CrudEvent<>(CrudEventType.DELETE == type ? null : model, CrudEventType.CREATE == type ? null : model, type, request);
        }
        listener.onApplicationEvent(event);
        verify(audit).record(AuditEvent.Category.RESOURCE, AuditEvent.Action.valueOf(type.name()), flowModel ? AuditEvent.Resource.FLOW : AuditEvent.Resource.EXECUTION,
            "tenant", "team", "id", actor, AuditEvent.Outcome.REPORTED, null, "CrudEvent." + type.name(), "request", null);
        if (flowModel) {
            FlowInterface flow = (FlowInterface) model;
            verify(flow).getTenantId();
            verify(flow).getNamespace();
            verify(flow).getId();
            verifyNoMoreInteractions(flow);
        }
    }

    @Test
    void ignoresUnknownObjectsWithoutSerializingThem() {
        Object sensitive = mock(Object.class);
        listener.onApplicationEvent(CrudEvent.create(sensitive));
        verifyNoInteractions(audit, sensitive);
    }

    @ParameterizedTest
    @org.junit.jupiter.params.provider.EnumSource(CrudEventType.class)
    void mcpServerEventsExcludeInstructionsAndOauthConfiguration(CrudEventType type) {
        var server = new McpServer("main", "server", "SecretDescription1", "SecretInstructions1", null, null, "SecretProvider1",
            java.util.List.of("SecretScope1"), false, false, false, java.time.Instant.EPOCH, null);
        listener.onApplicationEvent(new CrudEvent<>(CrudEventType.DELETE == type ? null : server, CrudEventType.CREATE == type ? null : server, type));
        verify(audit).record(AuditEvent.Category.RESOURCE, AuditEvent.Action.valueOf(type.name()), AuditEvent.Resource.MCP_SERVER, "main", null, "server", null,
            AuditEvent.Outcome.REPORTED, null, "CrudEvent." + type.name(), null, null);
    }

    static Stream<Arguments> mutations() {
        return Stream.of(CrudEventType.values()).flatMap(type -> Stream.of(Arguments.of(type, true), Arguments.of(type, false)));
    }
}
