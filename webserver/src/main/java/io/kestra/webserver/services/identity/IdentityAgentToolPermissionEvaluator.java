package io.kestra.webserver.services.identity;

import java.util.Optional;

import io.kestra.core.audit.AuditEvent;
import io.kestra.core.audit.AuditService;
import io.kestra.core.events.Actor;
import io.kestra.core.ai.agent.models.AgentPrincipal;
import io.kestra.webserver.services.ai.agent.tool.AgentToolPermissionEvaluator;
import io.kestra.webserver.services.ai.agent.tool.DefaultAgentToolPermissionEvaluator;
import io.kestra.webserver.services.ai.agent.tool.ToolCatalog;

import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Nullable;
import jakarta.inject.Singleton;
import jakarta.inject.Inject;

@Singleton
@Replaces(DefaultAgentToolPermissionEvaluator.class)
@Requires(beans = IdentityService.class)
public class IdentityAgentToolPermissionEvaluator implements AgentToolPermissionEvaluator {
    private final IdentityAuthorizationService authorization;
    private final Optional<AuditService> audit;

    public IdentityAgentToolPermissionEvaluator(IdentityAuthorizationService authorization) {
        this(authorization, Optional.empty());
    }

    @Inject
    public IdentityAgentToolPermissionEvaluator(IdentityAuthorizationService authorization, Optional<AuditService> audit) {
        this.authorization = authorization;
        this.audit = audit;
    }

    @Override
    public boolean isAllowed(ToolCatalog.ToolEntry entry, String tenant, @Nullable AgentPrincipal principal) {
        return principal != null && authorization.user(principal.userId())
            .map(authorization::isAdmin).orElse(false);
    }

    @Override
    public void denied(ToolCatalog.ToolEntry entry, String tenant, @Nullable AgentPrincipal principal) {
        audit.ifPresent(service -> service.record(AuditEvent.Category.ACCESS, AuditEvent.Action.EXECUTE, AuditEvent.Resource.PLATFORM_TOOL,
            tenant, null, entry.name(), new Actor(principal == null ? null : principal.userId(), null, null), AuditEvent.Outcome.DENIED,
            null, "ToolCatalog.dispatch", AuditService.requestId(), null));
    }
}
