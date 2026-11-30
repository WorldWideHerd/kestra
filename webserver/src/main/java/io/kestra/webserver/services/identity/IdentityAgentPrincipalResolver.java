package io.kestra.webserver.services.identity;

import java.util.List;

import io.kestra.core.ai.agent.models.AgentPrincipal;
import io.kestra.core.tenant.TenantService;
import io.kestra.webserver.services.ai.agent.AgentPrincipalResolver;
import io.kestra.webserver.services.ai.agent.DefaultAgentPrincipalResolver;

import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Nullable;
import jakarta.inject.Singleton;

@Singleton
@Replaces(DefaultAgentPrincipalResolver.class)
@Requires(beans = IdentityService.class)
public class IdentityAgentPrincipalResolver implements AgentPrincipalResolver {
    private final IdentityAuthorizationService authorization;
    private final TenantService tenants;

    public IdentityAgentPrincipalResolver(IdentityAuthorizationService authorization, TenantService tenants) {
        this.authorization = authorization;
        this.tenants = tenants;
    }

    @Override
    @Nullable
    public AgentPrincipal resolve() {
        return authorization.currentUser().map(user -> (AgentPrincipal) new IdentityPrincipal(user.id())).orElse(null);
    }

    @Override
    @Nullable
    public AgentPrincipal resolve(@Nullable String callerId, String tenant) {
        return tenants.listTenants().contains(tenant) && authorization.user(callerId).isPresent() ? new IdentityPrincipal(callerId) : null;
    }

    @Override
    public List<String> reachableTenants(@Nullable String callerId) {
        return authorization.user(callerId).isPresent() ? tenants.listTenants() : List.of();
    }

    private record IdentityPrincipal(String userId) implements AgentPrincipal {
    }
}
