package io.kestra.webserver.services.identity;

import io.kestra.core.events.Actor;
import io.kestra.core.identity.LocalUser;
import io.kestra.webserver.services.ActorResolver;
import io.kestra.webserver.services.DefaultActorResolver;

import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.propagation.PropagatedContext;
import io.micronaut.http.context.ServerRequestContext;
import jakarta.inject.Singleton;

@Singleton
@Replaces(DefaultActorResolver.class)
@Requires(beans = IdentityService.class)
public class IdentityActorResolver implements ActorResolver {
    private final IdentityService identity;

    public IdentityActorResolver(IdentityService identity) {
        this.identity = identity;
    }

    @Override
    public Actor resolve() {
        return PropagatedContext.getOrEmpty().find(Actor.class).orElseGet(() ->
            ServerRequestContext.currentRequest().map(request -> request.getAttribute(IdentityService.USER_ATTRIBUTE, LocalUser.class)
                .map(user -> identity.actor(request, user)).orElse(null)).orElse(null));
    }
}
