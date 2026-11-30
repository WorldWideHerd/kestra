package io.kestra.webserver.services.identity;

import io.kestra.core.models.AccessScope;
import io.kestra.mcp.DefaultMcpFlowToolAccessControl;
import io.kestra.mcp.McpFlowToolAccessControl;

import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Nullable;
import jakarta.inject.Singleton;

@Singleton
@Replaces(DefaultMcpFlowToolAccessControl.class)
@Requires(beans = IdentityService.class)
public class IdentityMcpFlowAccessControl implements McpFlowToolAccessControl {
    private final IdentityAuthorizationService authorization;

    public IdentityMcpFlowAccessControl(IdentityAuthorizationService authorization) {
        this.authorization = authorization;
    }

    @Override
    public AccessScope executableScope(@Nullable String callerId, String tenantId, String serverId) {
        return authorization.scope(authorization.user(callerId).orElse(null), true);
    }
}
