package io.kestra.webserver.filter;

import io.kestra.core.identity.LocalUser;
import io.kestra.core.audit.AuditContext;
import io.kestra.webserver.services.identity.IdentityService;
import io.kestra.webserver.services.identity.IdentityContext;
import io.kestra.webserver.services.identity.ServiceAccountService;

import io.micronaut.context.annotation.Requires;
import io.micronaut.core.order.Ordered;
import io.micronaut.core.propagation.MutablePropagatedContext;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.annotation.RequestFilter;
import io.micronaut.http.annotation.ServerFilter;
import io.micronaut.http.filter.ServerFilterPhase;

@ServerFilter("/**")
@Requires(beans = IdentityService.class)
public class IdentityActorFilter implements Ordered {
    private final IdentityService identity;

    public IdentityActorFilter(IdentityService identity) {
        this.identity = identity;
    }

    @RequestFilter
    public void propagate(HttpRequest<?> request, MutablePropagatedContext context) {
        request.getAttribute(AuditContext.REQUEST_ID, String.class).ifPresent(id -> context.add(new AuditContext(id)));
        request.getAttribute(IdentityService.USER_ATTRIBUTE, LocalUser.class)
            .ifPresent(user -> {
                context.add(identity.actor(request, user));
                context.add(new IdentityContext(user.id(), request.getAttribute(ServiceAccountService.TOKEN_ATTRIBUTE, String.class).orElse(null)));
            });
    }

    @Override
    public int getOrder() {
        return ServerFilterPhase.SECURITY.order() + 1;
    }
}
