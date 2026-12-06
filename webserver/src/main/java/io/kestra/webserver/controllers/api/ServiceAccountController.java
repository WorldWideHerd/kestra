package io.kestra.webserver.controllers.api;

import java.time.Instant;
import java.util.List;
import java.util.Set;

import io.kestra.core.identity.*;
import io.kestra.webserver.models.api.Pagination;
import io.kestra.webserver.responses.PagedResults;
import io.kestra.webserver.services.identity.IdentityService;
import io.kestra.webserver.services.identity.ServiceAccountService;
import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.annotation.*;
import io.micronaut.scheduling.TaskExecutors;
import io.micronaut.scheduling.annotation.ExecuteOn;
import io.swagger.v3.oas.annotations.Operation;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;

@Controller("/api/v1/identity/service-accounts")
@Requires(beans = IdentityService.class)
@ExecuteOn(TaskExecutors.IO)
public class ServiceAccountController {
    private final IdentityService identity;
    private final ServiceAccountService service;

    public ServiceAccountController(IdentityService identity, ServiceAccountService service) {
        this.identity = identity;
        this.service = service;
    }

    @Get
    @Operation(tags = {"Identity"}, summary = "List service accounts. Requires an administrator.")
    public HttpResponse<PagedResults<LocalServiceAccount>> list(HttpRequest<?> request, @Valid @RequestBean Pagination paging) {
        return noStore(PagedResults.of(service.list(identity.requireAdministrator(request), paging.page(), paging.size())));
    }

    @Get("/{id}")
    @Operation(tags = {"Identity"}, summary = "Retrieve service account permissions and version. Requires an administrator.")
    public HttpResponse<LocalServiceAccount> get(HttpRequest<?> request, String id) {
        return noStore(service.get(identity.requireAdministrator(request), id));
    }

    @Post
    @Operation(tags = {"Identity"}, summary = "Create a service account with namespace grants. Requires an administrator.")
    public HttpResponse<LocalServiceAccount> create(HttpRequest<?> request, @Valid @Body CreateAccount input) {
        return HttpResponse.created(service.create(identity.requireAdministrator(request), input.name(), input.description(), input.role(), input.namespaces()))
            .header("Cache-Control", "no-store");
    }

    @Put("/{id}")
    @Operation(tags = {"Identity"}, summary = "Update a service account and invalidate its tokens. Requires an administrator and current version.")
    public HttpResponse<LocalServiceAccount> update(HttpRequest<?> request, String id, @Valid @Body UpdateAccount input) {
        return noStore(service.update(identity.requireAdministrator(request), id, input.version(), input.name(), input.description(),
            input.disabled(), input.role(), input.namespaces()));
    }

    @Delete("/{id}{?version}")
    @Operation(tags = {"Identity"}, summary = "Delete a service account and its tokens. Requires an administrator and current version.")
    public HttpResponse<?> delete(HttpRequest<?> request, String id, @QueryValue @NotBlank @Size(max = 64) String version) {
        service.delete(identity.requireAdministrator(request), id, version);
        return HttpResponse.noContent().header("Cache-Control", "no-store");
    }

    @Get("/{id}/api-tokens")
    @Operation(tags = {"Identity"}, summary = "List API token metadata without credentials. Requires an administrator.")
    public HttpResponse<PagedResults<ApiToken>> tokens(HttpRequest<?> request, String id, @Valid @RequestBean Pagination paging) {
        return noStore(PagedResults.of(service.tokens(identity.requireAdministrator(request), id, paging.page(), paging.size()).map(ApiToken::of)));
    }

    @Post("/{id}/api-tokens")
    @Operation(tags = {"Identity"}, summary = "Issue an expiring scoped API token. The credential is returned once. Requires an administrator.")
    public HttpResponse<CreatedToken> issue(HttpRequest<?> request, String id, @Valid @Body CreateToken input) {
        return issued(request, id, input, null);
    }

    @Post("/{id}/api-tokens/{tokenId}/rotate")
    @Operation(tags = {"Identity"}, summary = "Atomically revoke an active API token and issue its replacement. Requires an administrator.")
    public HttpResponse<CreatedToken> rotate(HttpRequest<?> request, String id, String tokenId, @Valid @Body CreateToken input) {
        return issued(request, id, input, tokenId);
    }

    @Delete("/{id}/api-tokens/{tokenId}")
    @Operation(tags = {"Identity"}, summary = "Revoke an API token immediately. Requires an administrator.")
    public HttpResponse<?> revoke(HttpRequest<?> request, String id, String tokenId) {
        service.revoke(identity.requireAdministrator(request), id, tokenId);
        return HttpResponse.noContent().header("Cache-Control", "no-store");
    }

    private HttpResponse<CreatedToken> issued(HttpRequest<?> request, String id, CreateToken input, String replacing) {
        var issued = service.issue(identity.requireAdministrator(request), id, input.name(), input.scopes(), input.namespaces(), input.expiresAt(), replacing);
        return HttpResponse.created(new CreatedToken(ApiToken.of(issued.metadata()), issued.value())).header("Cache-Control", "no-store");
    }

    private static <T> HttpResponse<T> noStore(T body) { return HttpResponse.ok(body).header("Cache-Control", "no-store"); }

    public record CreateAccount(@NotBlank @Size(max = 256) String name, @Size(max = 2048) String description,
        LocalRole role, @Size(max = 100) List<@NotBlank @Size(max = 150) String> namespaces) { }

    public record UpdateAccount(@NotBlank @Size(max = 64) String version, @NotBlank @Size(max = 256) String name,
        @Size(max = 2048) String description, @NotNull Boolean disabled, @NotNull LocalRole role,
        @NotNull @Size(max = 100) List<@NotBlank @Size(max = 150) String> namespaces) { }

    public record CreateToken(@NotBlank @Size(max = 256) String name, @NotEmpty Set<@NotNull ApiTokenScope> scopes,
        @NotEmpty @Size(max = 100) List<@NotBlank @Size(max = 150) String> namespaces, @NotNull Instant expiresAt) { }

    public record ApiToken(String id, String accountId, String name, Set<ApiTokenScope> scopes, List<String> namespaces,
        Instant createdAt, Instant expiresAt, Instant revokedAt) {
        static ApiToken of(ServiceAccountToken token) {
            return new ApiToken(token.id(), token.accountId(), token.name(), token.scopes(), token.namespaces(), token.createdAt(), token.expiresAt(), token.revokedAt());
        }
    }

    public record CreatedToken(ApiToken metadata, String token) {
        @Override public String toString() { return "CreatedToken[redacted]"; }
    }
}
