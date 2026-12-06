package io.kestra.webserver.services.identity;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import io.kestra.core.audit.AuditEvent;
import io.kestra.core.audit.AuditService;
import io.kestra.core.events.Actor;
import io.kestra.core.exceptions.ValidationErrorException;
import io.kestra.core.identity.*;
import io.kestra.core.models.namespaces.NamespaceInterface;
import io.kestra.core.repositories.ArrayListTotal;
import io.kestra.core.utils.Hashing;
import io.kestra.core.utils.IdUtils;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.propagation.PropagatedContext;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.exceptions.HttpStatusException;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;

@Singleton
@Requires(property = "kestra.server.identity.enabled", value = "true")
@Requires(property = "micronaut.security.enabled", notEquals = "true")
@Requires(property = "kestra.server-type", pattern = "WEBSERVER|STANDALONE")
public class ServiceAccountService {
    public static final String TOKEN_PREFIX = "kestra_sa_";
    public static final String TOKEN_ATTRIBUTE = "io.kestra.identity.api-token";
    private static final Pattern TOKEN = Pattern.compile(TOKEN_PREFIX + "[A-Za-z0-9_-]{43}");
    private static final Pattern NAMESPACE = Pattern.compile(NamespaceInterface.ID_PATTERN);
    private static final SecureRandom RANDOM = new SecureRandom();
    private final ServiceAccountRepository repository;
    private final Optional<AuditService> audit;
    private final Clock clock;

    @Inject
    public ServiceAccountService(ServiceAccountRepository repository, Optional<AuditService> audit) {
        this(repository, audit, Clock.systemUTC());
    }

    ServiceAccountService(ServiceAccountRepository repository, Optional<AuditService> audit, Clock clock) {
        this.repository = repository;
        this.audit = audit;
        this.clock = clock;
    }

    public ArrayListTotal<LocalServiceAccount> list(LocalUser administrator, int page, int size) {
        administrator(administrator);
        return repository.list(page, size);
    }

    public LocalServiceAccount get(LocalUser administrator, String id) {
        administrator(administrator);
        return repository.find(id).orElseThrow(() -> new HttpStatusException(HttpStatus.NOT_FOUND, "The service account does not exist."));
    }

    public LocalServiceAccount create(LocalUser administrator, String name, String description, LocalRole role, List<String> namespaces) {
        administrator(administrator);
        LocalRole selected = role == null ? LocalRole.VIEWER : role;
        validateRole(selected);
        Instant now = Instant.ofEpochMilli(clock.millis());
        var account = new LocalServiceAccount("sa_" + IdUtils.create(), name(name), description(description), selected, namespaces(namespaces),
            false, IdUtils.create(), now, now);
        repository.create(account);
        record(administrator, AuditEvent.Action.CREATE, AuditEvent.Resource.SERVICE_ACCOUNT, account.id(), "create");
        return account;
    }

    public LocalServiceAccount update(LocalUser administrator, String id, String expectedVersion, String name, String description,
        boolean disabled, LocalRole role, List<String> namespaces) {
        var previous = get(administrator, id);
        validateRole(role);
        var updated = new LocalServiceAccount(id, name(name), description(description), role, namespaces(namespaces), disabled,
            IdUtils.create(), previous.createdAt(), Instant.ofEpochMilli(clock.millis()));
        if (!repository.update(updated, expectedVersion)) conflict();
        record(administrator, AuditEvent.Action.UPDATE, AuditEvent.Resource.SERVICE_ACCOUNT, id, "update");
        return updated;
    }

    public void delete(LocalUser administrator, String id, String expectedVersion) {
        get(administrator, id);
        if (!repository.delete(id, expectedVersion)) conflict();
        record(administrator, AuditEvent.Action.DELETE, AuditEvent.Resource.SERVICE_ACCOUNT, id, "delete");
    }

    public ArrayListTotal<ServiceAccountToken> tokens(LocalUser administrator, String id, int page, int size) {
        get(administrator, id);
        return repository.tokens(id, page, size);
    }

    public IssuedToken issue(LocalUser administrator, String id, String name, Set<ApiTokenScope> scopes, List<String> namespaces,
        Instant expiresAt, String replacing) {
        var account = get(administrator, id);
        if (account.disabled()) conflict();
        if (scopes == null || !scopes.contains(ApiTokenScope.READ) || scopes.stream().anyMatch(java.util.Objects::isNull) ||
            scopes.contains(ApiTokenScope.WRITE) && account.role() != LocalRole.EDITOR) invalid("Token scopes must include READ and cannot exceed the account's permissions.");
        List<String> grants = namespaces(namespaces);
        if (grants.isEmpty() || grants.stream().anyMatch(grant -> account.namespaces().stream().noneMatch(parent -> ServiceAccountCredentials.contains(parent, grant)))) {
            invalid("Token namespace grants must be non-empty and contained in the service account's grants.");
        }
        Instant now = Instant.ofEpochMilli(clock.millis());
        if (expiresAt == null || expiresAt.isBefore(now.plusSeconds(60)) || expiresAt.isAfter(now.plus(Duration.ofDays(365)))) {
            invalid("Tokens must expire between one minute and 365 days from now.");
        }
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        String value = TOKEN_PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        var token = new ServiceAccountToken(IdUtils.create(), id, name(name), Hashing.sha256Hex(value), account.version(), scopes, grants,
            now, expiresAt, null);
        if (!repository.issue(token, replacing, now)) conflict();
        record(administrator, AuditEvent.Action.CREATE, AuditEvent.Resource.API_TOKEN, token.id(), replacing == null ? "issue" : "rotate");
        return new IssuedToken(token, value);
    }

    public void revoke(LocalUser administrator, String id, String tokenId) {
        get(administrator, id);
        if (!repository.revoke(id, tokenId, clock.instant())) throw new HttpStatusException(HttpStatus.NOT_FOUND, "The API token does not exist.");
        record(administrator, AuditEvent.Action.DELETE, AuditEvent.Resource.API_TOKEN, tokenId, "revoke");
    }

    public Optional<LocalUser> authenticate(HttpRequest<?> request, String value) {
        if (!TOKEN.matcher(value).matches()) return Optional.empty();
        return repository.authenticate(Hashing.sha256Hex(value), clock.instant()).map(credentials -> {
            request.setAttribute(TOKEN_ATTRIBUTE, credentials.token().id());
            return credentials.principal();
        });
    }

    public static List<String> namespaces(List<String> values) {
        if (values == null) return List.of();
        if (values.size() > 100 || values.stream().anyMatch(value -> value == null || value.length() > 150 ||
            !("*".equals(value) || NAMESPACE.matcher(value).matches()))) invalid("Provide up to 100 valid namespace ids, or * for all namespaces.");
        return values.stream().distinct().sorted().toList();
    }

    private static void administrator(LocalUser user) {
        if (user == null || user.disabled() || user.role() != LocalRole.ADMIN) IdentityAuthorizationService.forbidden();
    }

    private static void validateRole(LocalRole role) {
        if (role != LocalRole.EDITOR && role != LocalRole.VIEWER) invalid("Service accounts require the Editor or Viewer role.");
    }

    private static String name(String value) {
        if (value == null || value.isBlank() || value.length() > 256) invalid("The name must contain between one and 256 characters.");
        return value.trim();
    }

    private static String description(String value) {
        if (value != null && value.length() > 2048) invalid("The description must contain at most 2048 characters.");
        return value;
    }

    private static void invalid(String message) { throw new ValidationErrorException(List.of(message)); }
    private static void conflict() { throw new HttpStatusException(HttpStatus.CONFLICT, "The account or token changed. Reload it before trying again."); }

    private void record(LocalUser administrator, AuditEvent.Action action, AuditEvent.Resource resource, String id, String operation) {
        Actor captured = PropagatedContext.getOrEmpty().find(Actor.class).orElse(null);
        audit.ifPresent(service -> service.record(AuditEvent.Category.ACCOUNT, action, resource, "main", null, id,
            new Actor(administrator.id(), captured == null ? null : captured.ipAddress(), null), AuditEvent.Outcome.SUCCESS, null,
            "ServiceAccountService." + operation, AuditService.requestId(), null));
    }

    public record IssuedToken(ServiceAccountToken metadata, String value) {
        @Override public String toString() { return "IssuedToken[redacted]"; }
    }
}
