package io.kestra.webserver.services.identity;

import java.util.Optional;

import io.kestra.core.audit.AuditEvent;
import io.kestra.core.audit.AuditService;
import io.kestra.core.events.Actor;
import io.kestra.core.models.AccessScope;
import io.kestra.mcp.DefaultMcpFlowToolAccessControl;
import io.kestra.mcp.McpFlowToolAccessControl;

import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Nullable;
import jakarta.inject.Singleton;
import jakarta.inject.Inject;

@Singleton
@Replaces(DefaultMcpFlowToolAccessControl.class)
@Requires(beans = IdentityService.class)
public class IdentityMcpFlowAccessControl implements McpFlowToolAccessControl {
    private final IdentityAuthorizationService authorization;
    private final Optional<AuditService> audit;

    public IdentityMcpFlowAccessControl(IdentityAuthorizationService authorization) {
        this(authorization, Optional.empty());
    }

    @Inject
    public IdentityMcpFlowAccessControl(IdentityAuthorizationService authorization, Optional<AuditService> audit) {
        this.authorization = authorization;
        this.audit = audit;
    }

    @Override
    public AccessScope executableScope(@Nullable String callerId, String tenantId, String serverId) {
        return authorization.scope(authorization.user(callerId).orElse(null), true);
    }

    @Override
    public void deniedExecution(@Nullable String callerId, String tenantId, String namespace, String flowId) {
        audit.ifPresent(service -> service.record(AuditEvent.Category.ACCESS, AuditEvent.Action.EXECUTE, AuditEvent.Resource.FLOW,
            tenantId, namespace, flowId, new Actor(callerId, null, null), AuditEvent.Outcome.DENIED, null,
            "McpToolService.execute", AuditService.requestId(), null));
    }
}
