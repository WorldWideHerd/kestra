package io.kestra.webserver.filter;

import java.util.Set;

import io.kestra.core.identity.LocalUser;
import io.kestra.webserver.services.identity.IdentityAuthorizationService;
import io.kestra.webserver.services.identity.IdentityPermission;
import io.kestra.webserver.services.identity.IdentityService;
import io.kestra.webserver.services.identity.ServiceAccountService;

import io.micronaut.context.annotation.Requires;
import io.micronaut.core.order.Ordered;
import io.micronaut.http.HttpMethod;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.annotation.RequestFilter;
import io.micronaut.http.annotation.ServerFilter;
import io.micronaut.http.filter.ServerFilterPhase;
import io.micronaut.web.router.MethodBasedRouteMatch;
import io.micronaut.web.router.RouteMatchUtils;

@ServerFilter("/**")
@Requires(beans = IdentityService.class)
public class IdentityAuthorizationFilter implements Ordered {
    private static final Set<String> MISC_READS = Set.of("getConfiguration", "getExpressionFilters", "getExpressionFunctions");
    private static final Set<String> IDENTITY_SELF_METHODS = Set.of("me", "changePassword");
    private static final Set<String> MCP_TRANSPORT_METHODS = Set.of("handleGetRequest", "handleDeleteRequest", "handleRequest");
    private final IdentityAuthorizationService authorization;

    public IdentityAuthorizationFilter(IdentityAuthorizationService authorization) {
        this.authorization = authorization;
    }

    @RequestFilter
    public void authorize(HttpRequest<?> request) {
        var user = request.getAttribute(IdentityService.USER_ATTRIBUTE, LocalUser.class);
        if (user.isEmpty() || authorization.isAdmin(user.get())) {
            return;
        }
        RouteMatchUtils.findRouteMatch(request).ifPresent(route -> {
            if (!(route instanceof MethodBasedRouteMatch<?, ?> method)) {
                return;
            }
            String controller = method.getDeclaringType().getSimpleName();
            String name = method.getMethodName();
            if (request.getAttribute(ServiceAccountService.TOKEN_ATTRIBUTE, String.class).isPresent()) {
                if (method.hasAnnotation(IdentityPermission.class) || controller.equals("IdentityController") && name.equals("me") ||
                    request.getMethod() == HttpMethod.GET && controller.equals("MiscController") && MISC_READS.contains(name)) return;
                IdentityAuthorizationService.forbidden();
            }
            if (method.hasAnnotation(IdentityPermission.class) || controller.equals("IdentityController") && IDENTITY_SELF_METHODS.contains(name) ||
                controller.equals("OidcController") && Set.of("link", "unlink", "identities").contains(name) ||
                controller.equals("McpToolController") && MCP_TRANSPORT_METHODS.contains(name)) {
                return;
            }
            if (request.getMethod() == HttpMethod.GET && controller.equals("MiscController") && MISC_READS.contains(name)) {
                return;
            }
            IdentityAuthorizationService.forbidden();
        });
    }

    @Override
    public int getOrder() {
        return ServerFilterPhase.SECURITY.order() + 2;
    }
}
