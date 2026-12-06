package io.kestra.webserver.services.audit;

import java.util.Map;
import java.util.Set;

import io.kestra.core.audit.AuditContext;
import io.kestra.core.audit.AuditEvent;
import io.kestra.core.audit.AuditService;
import io.kestra.core.events.Actor;
import io.kestra.core.identity.LocalUser;
import io.kestra.core.models.executions.Execution;
import io.kestra.webserver.services.identity.IdentityPermission;
import io.kestra.webserver.services.identity.IdentityService;
import io.kestra.webserver.services.identity.ServiceAccountService;
import io.kestra.webserver.utils.RequestUtils;

import io.micronaut.context.annotation.Requires;
import io.micronaut.context.annotation.Value;
import io.micronaut.http.HttpMethod;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.web.router.MethodBasedRouteMatch;
import io.micronaut.web.router.RouteMatch;
import io.micronaut.web.router.RouteMatchUtils;
import io.micronaut.web.router.UriRouteMatch;
import jakarta.inject.Singleton;

@Singleton
@Requires(beans = AuditService.class)
public class AuditHttpRecorder {
    private static final String ORIGINAL_ROUTE = "io.kestra.audit.original-route";
    private static final Set<HttpMethod> MUTATIONS = Set.of(HttpMethod.POST, HttpMethod.PUT, HttpMethod.PATCH, HttpMethod.DELETE);
    private final AuditService audit;
    private final String contextPath;

    public AuditHttpRecorder(AuditService audit, @Value("${micronaut.server.context-path:}") String contextPath) {
        this.audit = audit;
        this.contextPath = RequestUtils.normalizeContextPath(contextPath);
    }

    public boolean isApi(HttpRequest<?> request) {
        String path = RouteMatchUtils.findRouteMatch(request).filter(route -> route instanceof UriRouteMatch<?, ?>)
            .map(route -> ((UriRouteMatch<?, ?>) route).getRouteInfo().getUriMatchTemplate().toPathString())
            .orElse(request.getUri().getPath());
        return RequestUtils.stripContextPath(contextPath, path.replaceAll("/+", "/")).startsWith("/api/v1/");
    }

    public void prepare(HttpRequest<?> request) {
        RouteMatchUtils.findRouteMatch(request).ifPresent(route -> request.setAttribute(ORIGINAL_ROUTE, route));
    }

    public void record(HttpRequest<?> request, HttpResponse<?> response, int status) {
        if (!isApi(request)) return;
        var route = request.getAttribute(ORIGINAL_ROUTE, RouteMatch.class).or(() -> RouteMatchUtils.findRouteMatch(request));
        MethodBasedRouteMatch<?, ?> method = route.filter(value -> value instanceof MethodBasedRouteMatch<?, ?>)
            .map(value -> (MethodBasedRouteMatch<?, ?>) value).orElse(null);
        boolean denied = status == 401 || status == 403;
        if (!denied && !MUTATIONS.contains(request.getMethod())) return;
        String controller = method == null ? "unmatched" : method.getDeclaringType().getSimpleName();
        String name = method == null ? "request" : method.getMethodName();
        if (controller.equals("OidcController") && name.equals("callback")) return;
        boolean authentication = controller.equals("MiscController") && Set.of("login", "logout").contains(name);
        boolean readOnly = method != null && method.hasAnnotation(IdentityPermission.class) &&
            IdentityPermission.Action.READ == method.enumValue(IdentityPermission.class, "action", IdentityPermission.Action.class).orElse(IdentityPermission.Action.READ);
        if (!denied && readOnly) return;
        Map<String, Object> variables = route.filter(value -> value instanceof UriRouteMatch<?, ?>)
            .map(value -> ((UriRouteMatch<?, ?>) value).getVariableValues()).orElse(Map.of());
        AuditEvent.Resource resource = resource(controller, name);
        String namespace = value(variables, "namespace");
        String resourceId = switch (resource) {
            case ACCOUNT, SERVICE_ACCOUNT, FLOW, MCP_SERVER -> value(variables, "id");
            case API_TOKEN -> value(variables, "tokenId");
            case EXECUTION -> value(variables, "executionId");
            case KV, SECRET -> value(variables, "key");
            case TRIGGER -> value(variables, "triggerId");
            default -> null;
        };
        if (AuditEvent.Resource.EXECUTION == resource && response != null && response.getBody().orElse(null) instanceof Execution execution) {
            namespace = execution.getNamespace();
            resourceId = execution.getId();
        }
        LocalUser user = request.getAttribute(IdentityService.USER_ATTRIBUTE, LocalUser.class).orElse(null);
        String ip = request.getRemoteAddress().getAddress() == null ? null : request.getRemoteAddress().getAddress().getHostAddress();
        AuditEvent.Action action = authentication ? (name.equals("login") ? AuditEvent.Action.LOGIN : AuditEvent.Action.LOGOUT) : AuditEvent.Action.REQUEST;
        AuditEvent.Category category = authentication ? AuditEvent.Category.AUTHENTICATION : denied ? AuditEvent.Category.ACCESS : AuditEvent.Category.OPERATION;
        AuditEvent.Outcome outcome = denied ? AuditEvent.Outcome.DENIED : status >= 400 ? AuditEvent.Outcome.FAILURE :
            status == 202 || controller.equals("McpToolController") ? AuditEvent.Outcome.ACCEPTED : AuditEvent.Outcome.SUCCESS;
        audit.record(category, action, resource, "main", namespace, resourceId, new Actor(user == null ? null : user.id(), ip, null,
                request.getAttribute(ServiceAccountService.TOKEN_ATTRIBUTE, String.class).orElse(null)),
            outcome, status, controller + "." + name, request.getAttribute(AuditContext.REQUEST_ID, String.class).orElse(null), null);
    }

    private static String value(Map<String, Object> variables, String key) {
        return variables.get(key) instanceof String value ? value : null;
    }

    private static AuditEvent.Resource resource(String controller, String operation) {
        return switch (controller) {
            case "ServiceAccountController" -> switch (operation) {
                case "tokens", "issue", "rotate", "revoke" -> AuditEvent.Resource.API_TOKEN;
                default -> AuditEvent.Resource.SERVICE_ACCOUNT;
            };
            case "IdentityController", "MiscController", "OidcController" -> AuditEvent.Resource.ACCOUNT;
            case "FlowController", "ConcurrencyLimitController" -> AuditEvent.Resource.FLOW;
            case "ExecutionController", "LogController", "MetricController", "OutputController", "SearchableDataController" -> AuditEvent.Resource.EXECUTION;
            case "NamespaceFileController" -> AuditEvent.Resource.NAMESPACE_FILE;
            case "KVController" -> AuditEvent.Resource.KV;
            case "SecretController", "ManagedSecretController", "NamespaceSecretController" -> AuditEvent.Resource.SECRET;
            case "TriggerController" -> AuditEvent.Resource.TRIGGER;
            case "McpServerController", "McpToolController" -> AuditEvent.Resource.MCP_SERVER;
            case "PluginController" -> AuditEvent.Resource.PLUGIN;
            case "AuditLogController" -> AuditEvent.Resource.AUDIT_LOG;
            default -> AuditEvent.Resource.OTHER;
        };
    }
}
