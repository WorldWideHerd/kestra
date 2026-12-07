package io.kestra.webserver.services.identity;

import java.util.Optional;

import io.kestra.core.runners.RunContext;
import io.kestra.core.runners.RunContextSDKFactory;
import io.kestra.core.runners.SDK;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import jakarta.inject.Singleton;

@Singleton
@Replaces(RunContextSDKFactory.class)
@Requires(property = "kestra.server.identity.enabled", value = "true")
@Requires(property = "micronaut.security.enabled", notEquals = "true")
@Requires(property = "kestra.server-type", pattern = "WEBSERVER|STANDALONE")
public class IdentityRunContextSDKFactory extends RunContextSDKFactory {
    private final OwnerBootstrapConfiguration owner;

    public IdentityRunContextSDKFactory(OwnerBootstrapConfiguration owner) {
        this.owner = owner;
    }

    @Override
    public SDK create(ApplicationContext applicationContext, RunContext runContext) {
        SDK configured = super.create(applicationContext, runContext);
        if (configured.defaultAuthentication().isPresent() || owner.email() == null || owner.email().isBlank()
            || owner.password() == null || owner.password().isBlank()) {
            return configured;
        }
        var authentication = new SDK.Auth(Optional.empty(), Optional.empty(), Optional.of(owner.email()), Optional.of(owner.password()));
        return () -> Optional.of(authentication);
    }
}
