package io.kestra.webserver.controllers.api;

import io.kestra.webserver.annotation.AnonymousAccess;
import io.kestra.webserver.models.api.Pagination;
import io.kestra.webserver.responses.PagedResults;
import io.kestra.webserver.services.identity.oidc.OidcService;

import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Nullable;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.http.annotation.Body;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.Post;
import io.micronaut.http.annotation.QueryValue;
import io.micronaut.http.annotation.RequestBean;
import io.micronaut.scheduling.TaskExecutors;
import io.micronaut.scheduling.annotation.ExecuteOn;
import io.swagger.v3.oas.annotations.Operation;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

@Controller("/api/v1/identity/oidc")
@Requires(beans = OidcService.class)
@ExecuteOn(TaskExecutors.IO)
public class OidcController {
    private final OidcService oidc;

    public OidcController(OidcService oidc) {
        this.oidc = oidc;
    }

    @Get("/{provider}/login")
    @AnonymousAccess
    @Operation(tags = { "Identity" }, summary = "Start OIDC authentication with a configured provider.")
    public MutableHttpResponse<?> start(HttpRequest<?> request, String provider, @Nullable @QueryValue String from) {
        return oidc.start(request, provider, from);
    }

    @Get("/{provider}/callback")
    @AnonymousAccess
    @Operation(tags = { "Identity" }, summary = "Consume a single-use OIDC response and issue a local session.")
    public MutableHttpResponse<?> callback(HttpRequest<?> request, String provider) {
        return oidc.callback(request, provider);
    }

    @Post("/{provider}/link")
    @Operation(tags = { "Identity" }, summary = "Start explicit identity linking. Requires an active session and the current password; unavailable to the owner.")
    public MutableHttpResponse<OidcService.Start> link(HttpRequest<?> request, String provider, @Valid @Body Link input) {
        return oidc.link(request, provider, input.currentPassword(), input.from());
    }

    @Get("/identities")
    @Operation(tags = { "Identity" }, summary = "List your linked external identity references.")
    public HttpResponse<PagedResults<Binding>> identities(HttpRequest<?> request, @Valid @RequestBean Pagination paging) {
        return HttpResponse.ok(PagedResults.of(oidc.listIdentities(request, paging.page(), paging.size()).map(binding -> new Binding(binding.id(), binding.providerId(), binding.createdAt()))))
            .header("Cache-Control", "no-store");
    }

    @Post("/identities/{id}/unlink")
    @Operation(tags = { "Identity" }, summary = "Remove your identity binding and replace the session. Requires your current password.")
    public HttpResponse<IdentityController.ApiUser> unlink(HttpRequest<?> request, String id, @Valid @Body Unlink input) {
        var result = oidc.unlink(request, id, input.currentPassword());
        return result.body(IdentityController.ApiUser.of(result.body()));
    }

    public record Link(@NotBlank @Size(max = 256) String currentPassword, @Nullable @Size(max = 2048) String from) {
        @Override
        public String toString() {
            return "OidcLink[redacted]";
        }
    }

    public record Unlink(@NotBlank @Size(max = 256) String currentPassword) {
        @Override
        public String toString() {
            return "OidcUnlink[redacted]";
        }
    }

    public record Binding(String id, String providerId, java.time.Instant createdAt) {
    }
}
