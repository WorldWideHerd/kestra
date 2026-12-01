package io.kestra.webserver.services.identity;

import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import io.kestra.core.audit.AuditEvent;
import io.kestra.core.audit.AuditService;
import io.kestra.core.events.Actor;
import io.kestra.core.ai.agent.models.AgentPrincipal;
import io.kestra.webserver.services.ai.agent.tool.ToolCatalog;

import static org.mockito.Mockito.*;

class IdentityToolAuditTest {
    private final AuditService audit = mock(AuditService.class);
    private final IdentityAuthorizationService authorization = mock(IdentityAuthorizationService.class);

    @Test
    void discoveryChecksDoNotGenerateDenialEvents() {
        new IdentityMcpFlowAccessControl(authorization, Optional.of(audit)).executableScope("viewer", "main", "server");
        new IdentityAgentToolPermissionEvaluator(authorization, Optional.of(audit)).isAllowed(null, "main", null);
        verifyNoInteractions(audit);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void deniedFlowCallsRecordOnlyTheCallerAndFlowReference(boolean anonymous) {
        String caller = anonymous ? null : "viewer";
        new IdentityMcpFlowAccessControl(authorization, Optional.of(audit)).deniedExecution(caller, "main", "private", "flow");
        verify(audit).record(AuditEvent.Category.ACCESS, AuditEvent.Action.EXECUTE, AuditEvent.Resource.FLOW, "main", "private", "flow",
            new Actor(caller, null, null), AuditEvent.Outcome.DENIED, null, "McpToolService.execute", null, null);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void deniedPlatformCallsNeverRecordToolArguments(boolean anonymous) {
        ToolCatalog.ToolEntry entry = mock(ToolCatalog.ToolEntry.class);
        when(entry.name()).thenReturn("delete_flow");
        AgentPrincipal principal = anonymous ? null : mock(AgentPrincipal.class);
        if (principal != null) when(principal.userId()).thenReturn("viewer");
        new IdentityAgentToolPermissionEvaluator(authorization, Optional.of(audit)).denied(entry, "main", principal);
        verify(audit).record(AuditEvent.Category.ACCESS, AuditEvent.Action.EXECUTE, AuditEvent.Resource.PLATFORM_TOOL, "main", null, "delete_flow",
            new Actor(anonymous ? null : "viewer", null, null), AuditEvent.Outcome.DENIED, null, "ToolCatalog.dispatch", null, null);
        verify(entry).name();
        verifyNoMoreInteractions(entry);
    }
}
