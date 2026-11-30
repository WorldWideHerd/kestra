package io.kestra.webserver.services.identity;

import io.kestra.core.models.AccessScope;
import io.kestra.core.models.QueryFilter;
import io.kestra.core.repositories.GlobalNamespaceAccessControl;
import io.kestra.core.repositories.NamespaceAccessControl;

import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import jakarta.inject.Singleton;

@Singleton
@Replaces(GlobalNamespaceAccessControl.class)
@Requires(beans = IdentityService.class)
public class IdentityNamespaceAccessControl implements NamespaceAccessControl {
    private final IdentityAuthorizationService authorization;

    public IdentityNamespaceAccessControl(IdentityAuthorizationService authorization) {
        this.authorization = authorization;
    }

    @Override
    public AccessScope namespaceScope(QueryFilter.Resource resource) {
        return authorization.currentScope();
    }
}
