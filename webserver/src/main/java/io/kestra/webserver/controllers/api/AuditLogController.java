package io.kestra.webserver.controllers.api;

import java.time.Instant;

import io.kestra.core.audit.AuditEvent;
import io.kestra.core.audit.AuditQuery;
import io.kestra.core.audit.AuditRepository;
import io.kestra.core.audit.AuditService;
import io.kestra.core.exceptions.ValidationErrorException;
import io.kestra.core.tenant.TenantService;
import io.kestra.webserver.models.api.Pagination;
import io.kestra.webserver.responses.PagedResults;
import io.kestra.webserver.services.identity.IdentityService;

import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Nullable;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.QueryValue;
import io.micronaut.http.annotation.RequestBean;
import io.micronaut.scheduling.TaskExecutors;
import io.micronaut.scheduling.annotation.ExecuteOn;
import io.swagger.v3.oas.annotations.Operation;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Size;

@Controller("/api/v1/{tenant}/auditlogs")
@ExecuteOn(TaskExecutors.IO)
@Requires(beans = AuditService.class)
public class AuditLogController {
    private final AuditRepository repository;
    private final IdentityService identity;
    private final TenantService tenants;

    public AuditLogController(AuditRepository repository, IdentityService identity, TenantService tenants) {
        this.repository = repository;
        this.identity = identity;
        this.tenants = tenants;
    }

    @Get("/search")
    @Operation(tags = { "Audit logs" }, summary = "Search audit events. Requires an administrator.")
    public HttpResponse<PagedResults<AuditEvent>> search(HttpRequest<?> request, @Valid @RequestBean Pagination paging,
        @Nullable @QueryValue Instant from, @Nullable @QueryValue Instant to,
        @Nullable @QueryValue @Size(max = 256) String userId,
        @Nullable @QueryValue @Size(max = 150) String namespace,
        @Nullable @QueryValue AuditEvent.Category category, @Nullable @QueryValue AuditEvent.Action action,
        @Nullable @QueryValue AuditEvent.Resource resource, @Nullable @QueryValue @Size(max = 2048) String resourceId,
        @Nullable @QueryValue AuditEvent.Outcome outcome) {
        identity.requireAdministrator(request);
        try {
            var result = repository.find(tenants.resolveTenant(), new AuditQuery(from, to, userId, namespace, category, action, resource, resourceId, outcome), paging.page(), paging.size());
            return HttpResponse.ok(PagedResults.of(result)).header("Cache-Control", "no-store");
        } catch (IllegalArgumentException failure) {
            throw new ValidationErrorException(java.util.List.of("Provide a valid time range, page, and page size."));
        }
    }
}
