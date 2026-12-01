package io.kestra.core.audit;

import io.kestra.core.events.CrudEvent;
import io.kestra.core.mcp.models.McpServer;
import io.kestra.core.models.executions.Execution;
import io.kestra.core.models.flows.FlowInterface;

import io.micronaut.context.annotation.Requires;
import io.micronaut.context.event.ApplicationEventListener;
import jakarta.inject.Singleton;

@Singleton
@Requires(beans = AuditService.class)
public class AuditCrudEventListener implements ApplicationEventListener<CrudEvent<?>> {
    private final AuditService audit;

    public AuditCrudEventListener(AuditService audit) {
        this.audit = audit;
    }

    @Override
    public void onApplicationEvent(CrudEvent<?> event) {
        Object model = event.getModel() == null ? event.getPreviousModel() : event.getModel();
        Reference reference = switch (model) {
            case FlowInterface flow -> new Reference(AuditEvent.Resource.FLOW, flow.getTenantId(), flow.getNamespace(), flow.getId());
            case Execution execution -> new Reference(AuditEvent.Resource.EXECUTION, execution.getTenantId(), execution.getNamespace(), execution.getId());
            case McpServer server -> new Reference(AuditEvent.Resource.MCP_SERVER, server.tenantId(), null, server.id());
            case null, default -> null;
        };
        if (reference == null) {
            return;
        }
        String requestId = event.getRequest() == null ? AuditService.requestId() : event.getRequest()
            .getAttribute(AuditContext.REQUEST_ID, String.class).orElse(null);
        audit.record(AuditEvent.Category.RESOURCE, AuditEvent.Action.valueOf(event.getType().name()), reference.resource(),
            reference.tenantId(), reference.namespace(), reference.id(), event.getActor(), AuditEvent.Outcome.REPORTED,
            null, "CrudEvent." + event.getType().name(), requestId, null);
    }

    private record Reference(AuditEvent.Resource resource, String tenantId, String namespace, String id) {
    }
}
