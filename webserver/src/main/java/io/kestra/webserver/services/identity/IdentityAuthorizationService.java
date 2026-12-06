package io.kestra.webserver.services.identity;

import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

import io.kestra.core.exceptions.ValidationErrorException;
import io.kestra.core.identity.IdentityRepository;
import io.kestra.core.identity.LocalRole;
import io.kestra.core.identity.LocalUser;
import io.kestra.core.identity.ServiceAccountRepository;
import java.time.Instant;
import jakarta.inject.Inject;
import io.kestra.core.models.AccessScope;

import io.micronaut.context.annotation.Requires;
import io.micronaut.core.propagation.PropagatedContext;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.exceptions.HttpStatusException;
import jakarta.inject.Singleton;

@Singleton
@Requires(beans = IdentityService.class)
public class IdentityAuthorizationService {
    private static final Pattern NAMESPACE = Pattern.compile("[a-z0-9][a-z0-9_-]*(?:\\.[a-z0-9][a-z0-9_-]*)*");
    private final IdentityRepository repository;
    private final Optional<ServiceAccountRepository> serviceAccounts;

    public IdentityAuthorizationService(IdentityRepository repository) {
        this(repository, Optional.empty());
    }

    @Inject
    public IdentityAuthorizationService(IdentityRepository repository, Optional<ServiceAccountRepository> serviceAccounts) {
        this.repository = repository;
        this.serviceAccounts = serviceAccounts;
    }

    public Optional<LocalUser> currentUser() {
        return PropagatedContext.getOrEmpty().find(IdentityContext.class).flatMap(context -> context.tokenId() == null
            ? user(context.userId()) : serviceAccounts.flatMap(accounts -> accounts.credentials(context.userId(), context.tokenId(), Instant.now()))
                .map(io.kestra.core.identity.ServiceAccountCredentials::principal));
    }

    public Optional<LocalUser> user(String id) {
        return id == null ? Optional.empty() : repository.findById(id).filter(user -> !user.disabled());
    }

    public boolean isAdmin(LocalUser user) {
        return user != null && !user.disabled() && LocalRole.ADMIN == user.role();
    }

    public AccessScope scope(LocalUser user, boolean write) {
        if (user == null || user.disabled() || write && LocalRole.VIEWER == user.role()) {
            return AccessScope.denyAll();
        }
        return user.namespaces().contains("*") ? AccessScope.global() : AccessScope.namespaces(user.namespaces());
    }

    public AccessScope currentScope() {
        // Background workers have no HTTP caller; an authenticated context that lost its account must deny access.
        return PropagatedContext.getOrEmpty().find(IdentityContext.class).isEmpty()
            ? AccessScope.global() : scope(currentUser().orElse(null), false);
    }

    public boolean allows(LocalUser user, boolean write, String namespace) {
        AccessScope scope = scope(user, write);
        return AccessScope.Kind.GLOBAL == scope.kind() || AccessScope.Kind.NAMESPACES == scope.kind() && namespace != null &&
            scope.namespaces().stream().anyMatch(grant -> namespace.equals(grant) || namespace.startsWith(grant + "."));
    }

    public void require(LocalUser user, boolean write, String namespace) {
        if (!allows(user, write, namespace)) {
            forbidden();
        }
    }

    public void requireGlobal(LocalUser user, boolean write) {
        if (scope(user, write).kind() != AccessScope.Kind.GLOBAL) {
            forbidden();
        }
    }

    public static List<String> validateNamespaces(LocalRole role, List<String> namespaces) {
        if (LocalRole.ADMIN == role) {
            return List.of("*");
        }
        if (namespaces == null) {
            return List.of();
        }
        if (namespaces.size() > 100 || namespaces.stream().anyMatch(namespace -> namespace == null ||
            namespace.length() > 150 || !(namespace.equals("*") || NAMESPACE.matcher(namespace).matches()))) {
            throw new ValidationErrorException(List.of("Provide up to 100 namespace ids of at most 150 characters, or * for all namespaces."));
        }
        return namespaces.stream().distinct().sorted().toList();
    }

    public static void forbidden() {
        throw new HttpStatusException(HttpStatus.FORBIDDEN, "You do not have permission to perform this operation.");
    }
}
