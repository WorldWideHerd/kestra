package io.kestra.webserver.controllers.api;

import java.time.Instant;
import java.util.List;

import io.kestra.core.identity.LocalUser;
import io.kestra.core.identity.LocalRole;
import io.kestra.webserver.models.api.Pagination;
import io.kestra.webserver.responses.PagedResults;
import io.kestra.webserver.services.identity.IdentityService;

import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Nullable;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.http.annotation.Body;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.Post;
import io.micronaut.http.annotation.Put;
import io.micronaut.http.annotation.RequestBean;
import io.micronaut.scheduling.TaskExecutors;
import io.micronaut.scheduling.annotation.ExecuteOn;
import io.swagger.v3.oas.annotations.Operation;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

@Controller("/api/v1/identity")
@Requires(beans = IdentityService.class)
@ExecuteOn(TaskExecutors.IO)
public class IdentityController {
    private final IdentityService identity;

    public IdentityController(IdentityService identity) {
        this.identity = identity;
    }

    @Get("/me")
    @Operation(tags = { "Identity" }, summary = "Retrieve the authenticated account.")
    public HttpResponse<ApiUser> me(HttpRequest<?> request) {
        return HttpResponse.ok(ApiUser.of(identity.requireUser(request))).header("Cache-Control", "no-store");
    }

    @Get("/users")
    @Operation(tags = { "Identity" }, summary = "List accounts. Requires an administrator.")
    public PagedResults<ApiUser> list(HttpRequest<?> request, @Valid @RequestBean Pagination paging) {
        identity.requireAdministrator(request);
        return PagedResults.of(identity.listUsers(paging.page(), paging.size()).map(ApiUser::of));
    }

    @Post("/users")
    @Operation(tags = { "Identity" }, summary = "Create an account. Requires an administrator; only the owner may assign Admin.")
    public HttpResponse<ApiUser> create(HttpRequest<?> request, @Valid @Body CreateUser input) {
        LocalUser administrator = identity.requireAdministrator(request);
        return HttpResponse.created(ApiUser.of(identity.createUser(administrator, input.email(), input.name(), input.password(), input.role(), input.namespaces())));
    }

    @Put("/users/{id}")
    @Operation(tags = { "Identity" }, summary = "Update an account and invalidate its sessions. Only the owner may manage administrators.")
    public ApiUser update(HttpRequest<?> request, String id, @Valid @Body UpdateUser input) {
        LocalUser administrator = identity.requireAdministrator(request);
        return ApiUser.of(identity.updateUser(administrator, id, input.name(), input.disabled(), input.password(), input.role(), input.namespaces()));
    }

    @Post("/password")
    @Operation(tags = { "Identity" }, summary = "Change your password and replace the current session. Invalidates all previous sessions.")
    public MutableHttpResponse<ApiUser> changePassword(HttpRequest<?> request, @Valid @Body ChangePassword input) {
        LocalUser updated = identity.changePassword(identity.requireUser(request), input.currentPassword(), input.password());
        return identity.signIn(request, updated, HttpResponse.ok(ApiUser.of(updated)));
    }

    public record ApiUser(String id, String email, String name, boolean owner, boolean disabled, Instant createdAt,
        LocalRole role, List<String> namespaces) {
        public static ApiUser of(LocalUser user) {
            return new ApiUser(user.id(), user.email(), user.name(), user.owner(), user.disabled(), user.createdAt(), user.role(), user.namespaces());
        }
    }

    public record CreateUser(@NotBlank @Email @Size(max = 256) String email,
        @NotBlank @Size(max = 256) String name, @NotBlank @Size(min = 8, max = 256) String password,
        @Nullable LocalRole role, @Nullable @Size(max = 100) List<@NotBlank @Size(max = 150) String> namespaces) {
        @Override
        public String toString() {
            return "CreateUser[redacted]";
        }
    }

    public record UpdateUser(@NotBlank @Size(max = 256) String name, @NotNull Boolean disabled,
        @Nullable @Size(min = 8, max = 256) String password, @Nullable LocalRole role,
        @Nullable @Size(max = 100) List<@NotBlank @Size(max = 150) String> namespaces) {
        @Override
        public String toString() {
            return "UpdateUser[redacted]";
        }
    }

    public record ChangePassword(@NotBlank @Size(max = 256) String currentPassword,
        @NotBlank @Size(min = 8, max = 256) String password) {
        @Override
        public String toString() {
            return "ChangePassword[redacted]";
        }
    }
}
