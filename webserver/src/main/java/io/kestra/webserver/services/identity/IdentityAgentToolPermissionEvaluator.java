package io.kestra.webserver.services.identity;

import io.kestra.core.ai.agent.models.AgentPrincipal;
import io.kestra.webserver.services.ai.agent.tool.AgentToolPermissionEvaluator;
import io.kestra.webserver.services.ai.agent.tool.DefaultAgentToolPermissionEvaluator;
import io.kestra.webserver.services.ai.agent.tool.ToolCatalog;

import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Nullable;
import jakarta.inject.Singleton;

@Singleton
@Replaces(DefaultAgentToolPermissionEvaluator.class)
@Requires(beans = IdentityService.class)
public class IdentityAgentToolPermissionEvaluator implements AgentToolPermissionEvaluator {
    private final IdentityAuthorizationService authorization;

    public IdentityAgentToolPermissionEvaluator(IdentityAuthorizationService authorization) {
        this.authorization = authorization;
    }

    @Override
    public boolean isAllowed(ToolCatalog.ToolEntry entry, String tenant, @Nullable AgentPrincipal principal) {
        return principal != null && authorization.user(principal.userId())
            .map(authorization::isAdmin).orElse(false);
    }
}
