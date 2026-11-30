package io.kestra.webserver.services.identity;

import io.kestra.core.models.AccessScope;
import io.kestra.core.repositories.log.GlobalLogDataStoreAccessControl;
import io.kestra.core.repositories.log.LogDataStoreAccessControl;

import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import jakarta.inject.Singleton;

@Singleton
@Replaces(GlobalLogDataStoreAccessControl.class)
@Requires(beans = IdentityService.class)
public class IdentityLogAccessControl implements LogDataStoreAccessControl {
    private final IdentityAuthorizationService authorization;

    public IdentityLogAccessControl(IdentityAuthorizationService authorization) {
        this.authorization = authorization;
    }

    @Override
    public AccessScope namespaceScope() {
        return authorization.currentScope();
    }
}
