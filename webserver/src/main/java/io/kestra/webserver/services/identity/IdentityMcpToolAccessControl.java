package io.kestra.webserver.services.identity;

import java.util.Optional;

import io.kestra.core.identity.LocalUser;
import io.kestra.mcp.DefaultMcpToolAccessControl;
import io.kestra.mcp.McpToolAccessControl;

import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpRequest;
import jakarta.inject.Singleton;

@Singleton
@Replaces(DefaultMcpToolAccessControl.class)
@Requires(beans = IdentityService.class)
public class IdentityMcpToolAccessControl implements McpToolAccessControl {
    @Override
    public Optional<String> callerId(HttpRequest<?> request) {
        return request.getAttribute(IdentityService.USER_ATTRIBUTE, LocalUser.class).map(LocalUser::id);
    }

    @Override
    public Optional<String> callerName(HttpRequest<?> request) {
        return request.getAttribute(IdentityService.USER_ATTRIBUTE, LocalUser.class).map(LocalUser::email);
    }
}
