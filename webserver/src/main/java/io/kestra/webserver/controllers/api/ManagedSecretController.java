package io.kestra.webserver.controllers.api;

import io.kestra.core.tenant.TenantService;
import io.kestra.webserver.models.api.secret.ApiSecretMeta;
import io.kestra.webserver.services.ManagedSecretService;
import io.kestra.webserver.services.identity.IdentityPermission;

import com.fasterxml.jackson.annotation.JsonProperty;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Nullable;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.annotation.Body;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Delete;
import io.micronaut.http.annotation.Patch;
import io.micronaut.http.annotation.Post;
import io.micronaut.http.annotation.Put;
import io.micronaut.http.annotation.QueryValue;
import io.micronaut.scheduling.TaskExecutors;
import io.micronaut.scheduling.annotation.ExecuteOn;
import io.swagger.v3.oas.annotations.Operation;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

@Controller("/api/v1/{tenant}")
@Requires(beans = ManagedSecretService.class)
@ExecuteOn(TaskExecutors.IO)
public class ManagedSecretController {
    private final ManagedSecretService secrets;
    private final TenantService tenants;

    public ManagedSecretController(ManagedSecretService secrets, TenantService tenants) {
        this.secrets = secrets;
        this.tenants = tenants;
    }

    @Post("/namespaces/{namespace}/secrets")
    @IdentityPermission(action = IdentityPermission.Action.WRITE)
    @Operation(tags = {"Secrets"}, summary = "Create an encrypted namespace secret. Returns metadata only.")
    public HttpResponse<ApiSecretMeta> create(String namespace, @Valid @Body Create input) {
        return HttpResponse.created(new ApiSecretMeta(secrets.create(tenants.resolveTenant(), namespace, input.key(), input.value(), input.description()))).header("Cache-Control", "no-store");
    }

    @Put("/namespaces/{namespace}/secrets/{key}")
    @IdentityPermission(action = IdentityPermission.Action.WRITE)
    @Operation(tags = {"Secrets"}, summary = "Replace a secret value and metadata using its current version.")
    public HttpResponse<ApiSecretMeta> update(String namespace, String key, @Valid @Body Update input) {
        return HttpResponse.ok(new ApiSecretMeta(secrets.update(tenants.resolveTenant(), namespace, key, input.version(), input.value(), input.description(), true)))
            .header("Cache-Control", "no-store");
    }

    @Patch("/namespaces/{namespace}/secrets/{key}")
    @IdentityPermission(action = IdentityPermission.Action.WRITE)
    @Operation(tags = {"Secrets"}, summary = "Update metadata while retaining the existing secret value.")
    public HttpResponse<ApiSecretMeta> patch(String namespace, String key, @Valid @Body Metadata input) {
        return HttpResponse.ok(new ApiSecretMeta(secrets.update(tenants.resolveTenant(), namespace, key, input.version(), null, input.description(), false)))
            .header("Cache-Control", "no-store");
    }

    @Delete("/namespaces/{namespace}/secrets/{key}")
    @IdentityPermission(action = IdentityPermission.Action.WRITE)
    @Operation(tags = {"Secrets"}, summary = "Delete a secret using its current version.")
    public HttpResponse<?> delete(String namespace, String key, @QueryValue @NotBlank @Size(max = 64) String version) {
        secrets.delete(tenants.resolveTenant(), namespace, key, version);
        return HttpResponse.noContent().header("Cache-Control", "no-store");
    }

    @Post("/secrets/rotate")
    @Operation(tags = {"Secrets"}, summary = "Re-encrypt a bounded batch using the configured active key. Requires an administrator.")
    public HttpResponse<ManagedSecretService.Rotation> rotate(@Nullable @QueryValue String afterId,
        @QueryValue(defaultValue = "100") @Min(1) @Max(1000) int size) {
        return HttpResponse.ok(secrets.rotate(tenants.resolveTenant(), afterId, size)).header("Cache-Control", "no-store");
    }

    public record Create(@NotBlank @Size(max = 256) String key,
        @JsonProperty(access = JsonProperty.Access.WRITE_ONLY) @NotNull @Size(max = 65_536) String value, @Nullable @Size(max = 2048) String description) {
        @Override public String toString() { return "CreateSecret[redacted]"; }
    }

    public record Update(@NotBlank @Size(max = 64) String version,
        @JsonProperty(access = JsonProperty.Access.WRITE_ONLY) @NotNull @Size(max = 65_536) String value, @Nullable @Size(max = 2048) String description) {
        @Override public String toString() { return "UpdateSecret[redacted]"; }
    }

    public record Metadata(@NotBlank @Size(max = 64) String version, @Nullable @Size(max = 2048) String description) {
    }
}
