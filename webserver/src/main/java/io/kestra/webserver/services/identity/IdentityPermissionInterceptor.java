package io.kestra.webserver.services.identity;

import java.util.List;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Map;
import java.util.Optional;
import java.net.URI;

import io.kestra.core.identity.LocalUser;
import io.kestra.core.models.AccessScope;
import io.kestra.core.models.QueryFilter;
import io.kestra.webserver.controllers.domain.IdWithNamespace;
import io.kestra.webserver.controllers.api.ExecutionController.SetLabelsByIdsRequest;
import io.kestra.webserver.controllers.api.TriggerController.ApiTriggerId;
import io.kestra.webserver.controllers.api.TriggerController.ApiCreateBackfillRequest;
import io.kestra.webserver.controllers.api.TriggerController.ApiDisableTriggerRequest;
import io.kestra.webserver.controllers.api.TriggerController.SetDisabledRequest;
import io.kestra.core.repositories.ExecutionRepositoryInterface;
import io.kestra.core.serializers.YamlParser;
import io.kestra.core.tenant.TenantService;

import io.micronaut.aop.InterceptorBean;
import io.micronaut.aop.MethodInterceptor;
import io.micronaut.aop.MethodInvocationContext;
import io.micronaut.core.annotation.Nullable;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.exceptions.HttpStatusException;
import jakarta.inject.Singleton;

@Singleton
@InterceptorBean(IdentityPermission.class)
public class IdentityPermissionInterceptor implements MethodInterceptor<Object, Object> {
    private final Optional<IdentityAuthorizationService> authorization;
    private final ExecutionRepositoryInterface executions;
    private final TenantService tenants;

    public IdentityPermissionInterceptor(Optional<IdentityAuthorizationService> authorization,
        ExecutionRepositoryInterface executions, TenantService tenants) {
        this.authorization = authorization;
        this.executions = executions;
        this.tenants = tenants;
    }

    @Override
    @Nullable
    public Object intercept(MethodInvocationContext<Object, Object> context) {
        if (authorization.isEmpty()) {
            return context.proceed();
        }
        IdentityAuthorizationService policy = authorization.get();
        LocalUser user = policy.currentUser().orElseThrow(() -> new HttpStatusException(HttpStatus.UNAUTHORIZED, "Authentication is required."));
        if (policy.isAdmin(user)) {
            return context.proceed();
        }
        boolean write = context.enumValue(IdentityPermission.class, "action", IdentityPermission.Action.class)
            .orElse(IdentityPermission.Action.READ) == IdentityPermission.Action.WRITE;
        IdentityPermission.Scope scope = context.enumValue(IdentityPermission.class, IdentityPermission.Scope.class)
            .orElse(IdentityPermission.Scope.RESOURCE);
        Map<String, Object> arguments = context.getParameterValueMap();
        if (arguments.get("path") instanceof URI path && "file".equalsIgnoreCase(path.getScheme())) {
            IdentityAuthorizationService.forbidden();
        }
        if (arguments.get("path") instanceof URI path && "nsfile".equalsIgnoreCase(path.getScheme()) && path.getAuthority() != null) {
            policy.require(user, write, path.getAuthority());
        }
        switch (scope) {
            case QUERY -> {
                if (write) {
                    AccessScope allowed = policy.scope(user, true);
                    if (AccessScope.Kind.DENY_ALL == allowed.kind()) {
                        IdentityAuthorizationService.forbidden();
                    }
                    if (AccessScope.Kind.NAMESPACES == allowed.kind()) {
                        restrictQuery(context, arguments, allowed.namespaces());
                    }
                }
            }
            case GLOBAL -> policy.requireGlobal(user, write);
            case RESOURCE -> {
                String namespaceParameter = context.stringValue(IdentityPermission.class, "namespace").orElse("namespace");
                if (arguments.get(namespaceParameter) instanceof String namespace) {
                    policy.require(user, write, namespace);
                } else if (arguments.get("executionId") instanceof String executionId) {
                    checkExecution(policy, user, write, executionId);
                } else {
                    IdentityAuthorizationService.forbidden();
                }
            }
            case FLOW_SOURCE -> {
                String namespace = (String) arguments.get("namespace");
                if (namespace != null) {
                    policy.require(user, write, namespace);
                }
                Object source = arguments.getOrDefault("flow", arguments.get("source"));
                try {
                    Map<?, ?> flow = YamlParser.parse((String) source, Map.class, false);
                    policy.require(user, write, flow != null && flow.get("namespace") instanceof String value ? value : null);
                } catch (jakarta.validation.ConstraintViolationException e) {
                    if (namespace == null || !Boolean.TRUE.equals(arguments.get("draft"))) {
                        throw e;
                    }
                }
            }
            case FLOW_IDS -> {
                for (Object value : (List<?>) arguments.get("ids")) {
                    if (!(value instanceof IdWithNamespace id)) {
                        IdentityAuthorizationService.forbidden();
                    } else {
                        policy.require(user, write, id.getNamespace());
                    }
                }
                if (write && AccessScope.Kind.DENY_ALL == policy.scope(user, true).kind()) {
                    IdentityAuthorizationService.forbidden();
                }
            }
            case EXECUTION_IDS -> {
                if (write && AccessScope.Kind.DENY_ALL == policy.scope(user, true).kind()) {
                    IdentityAuthorizationService.forbidden();
                }
                Object body = arguments.get(context.stringValue(IdentityPermission.class, "body").orElse("request"));
                Object ids = body instanceof SetLabelsByIdsRequest request ? request.executionsId() : arguments.get("executionsId");
                if (!(ids instanceof List<?> targets)) {
                    throw new HttpStatusException(HttpStatus.BAD_REQUEST, "Execution ids are required.");
                }
                for (Object value : targets) {
                    if (!(value instanceof String id) || id.isBlank()) {
                        throw new HttpStatusException(HttpStatus.BAD_REQUEST, "Each execution id must be a non-empty string.");
                    }
                    checkExecution(policy, user, write, id);
                }
            }
            case TRIGGER_BODY -> {
                Object body = arguments.get(context.stringValue(IdentityPermission.class, "body").orElse("request"));
                List<String> targets = switch (body) {
                    case ApiTriggerId trigger -> Collections.singletonList(trigger.namespace());
                    case ApiCreateBackfillRequest request -> Collections.singletonList(request.namespace());
                    case ApiDisableTriggerRequest request -> Collections.singletonList(request.namespace());
                    case SetDisabledRequest request -> request.triggers() == null ? List.of() : request.triggers().stream()
                        .map(trigger -> trigger == null ? null : trigger.namespace()).toList();
                    case List<?> triggers -> triggers.stream().map(trigger -> trigger instanceof ApiTriggerId id ? id.namespace() : null).toList();
                    case null, default -> List.of();
                };
                if (targets.isEmpty()) {
                    IdentityAuthorizationService.forbidden();
                }
                targets.forEach(namespace -> policy.require(user, write, namespace));
            }
        }
        return context.proceed();
    }

    @SuppressWarnings("unchecked")
    private void restrictQuery(MethodInvocationContext<Object, Object> context, Map<String, Object> arguments, List<String> namespaces) {
        if (!context.getParameters().containsKey("filters")) {
            IdentityAuthorizationService.forbidden();
        }
        List<QueryFilter> filters = new ArrayList<>(arguments.get("filters") == null ? List.of() : (List<QueryFilter>) arguments.get("filters"));
        List<QueryFilter> grants = namespaces.stream().flatMap(namespace -> java.util.stream.Stream.of(
            new QueryFilter(QueryFilter.Field.NAMESPACE, QueryFilter.Op.EQUALS, namespace, null, null),
            new QueryFilter(QueryFilter.Field.NAMESPACE, QueryFilter.Op.STARTS_WITH, namespace + ".", null, null)
        )).toList();
        filters.add(new QueryFilter(null, null, null, QueryFilter.Logical.OR, grants));
        ((io.micronaut.core.type.MutableArgumentValue<Object>) context.getParameters().get("filters")).setValue(filters);
    }

    private void checkExecution(IdentityAuthorizationService policy, LocalUser user, boolean write, String id) {
        var execution = executions.findById(tenants.resolveTenant(), id)
            .orElseThrow(() -> new HttpStatusException(HttpStatus.NOT_FOUND, "The execution does not exist."));
        policy.require(user, write, execution.getNamespace());
    }
}
