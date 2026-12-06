package io.kestra.webserver.services;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.HashSet;

import io.kestra.core.audit.AuditEvent;
import io.kestra.core.audit.AuditService;
import io.kestra.core.events.Actor;
import io.kestra.core.models.AccessScope;
import io.kestra.core.models.QueryFilter;
import io.kestra.core.repositories.ArrayListTotal;
import io.kestra.core.secret.EncryptedSecret;
import io.kestra.core.secret.ManagedSecretCipher;
import io.kestra.core.secret.ManagedSecretConfiguration;
import io.kestra.core.secret.ManagedSecretRepository;
import io.kestra.core.secret.SecretIdentifiers;
import io.kestra.core.secret.SecretMetadata;
import io.kestra.core.utils.IdUtils;
import io.kestra.webserver.services.identity.IdentityAuthorizationService;

import io.micronaut.context.annotation.Requires;
import io.micronaut.core.propagation.PropagatedContext;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.exceptions.HttpStatusException;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;

@Singleton
@Requires(beans = {ManagedSecretRepository.class, ManagedSecretCipher.class})
public class ManagedSecretService {
    private final ManagedSecretRepository repository;
    private final ManagedSecretCipher cipher;
    private final ManagedSecretConfiguration configuration;
    private final Optional<IdentityAuthorizationService> authorization;
    private final Optional<AuditService> audit;
    private final Clock clock;

    @Inject
    public ManagedSecretService(ManagedSecretRepository repository, ManagedSecretCipher cipher, ManagedSecretConfiguration configuration,
        Optional<IdentityAuthorizationService> authorization, Optional<AuditService> audit) {
        this(repository, cipher, configuration, authorization, audit, Clock.systemUTC());
    }

    ManagedSecretService(ManagedSecretRepository repository, ManagedSecretCipher cipher, ManagedSecretConfiguration configuration,
        Optional<IdentityAuthorizationService> authorization, Optional<AuditService> audit, Clock clock) {
        this.repository = repository;
        this.cipher = cipher;
        this.configuration = configuration;
        this.authorization = authorization;
        this.audit = audit;
        this.clock = clock;
    }

    public ArrayListTotal<SecretMetadata> search(String tenantId, List<QueryFilter> filters, int page, int size) {
        return repository.search(tenantId, scope(), filters, page, size);
    }

    public SecretMetadata create(String tenantId, String namespace, String key, String value, String description) {
        require(namespace, true);
        SecretIdentifiers.validate(tenantId, namespace);
        Instant now = Instant.ofEpochMilli(clock.millis());
        var metadata = new SecretMetadata(tenantId, namespace, SecretIdentifiers.key(key), description(description), IdUtils.create(), now, now);
        var encrypted = cipher.encrypt(metadata, value);
        if (!repository.create(encrypted)) throw new HttpStatusException(HttpStatus.CONFLICT, "A secret with this key already exists in the namespace.");
        record(AuditEvent.Action.CREATE, metadata, "ManagedSecretService.create");
        return metadata;
    }

    public SecretMetadata update(String tenantId, String namespace, String key, String expectedVersion, String value, String description, boolean replaceValue) {
        require(namespace, true);
        String canonical = SecretIdentifiers.key(key);
        var before = repository.find(tenantId, namespace, canonical).orElseThrow(() -> new HttpStatusException(HttpStatus.NOT_FOUND, "The secret does not exist."));
        if (!before.metadata().version().equals(expectedVersion)) conflict();
        var metadata = new SecretMetadata(tenantId, namespace, canonical, description(description), IdUtils.create(), before.metadata().createdAt(), Instant.ofEpochMilli(clock.millis()));
        String plaintext = replaceValue ? value : cipher.decrypt(tenantId, namespace, canonical, before);
        var encrypted = cipher.encrypt(metadata, plaintext);
        if (!repository.update(encrypted, expectedVersion)) conflict();
        record(AuditEvent.Action.UPDATE, metadata, "ManagedSecretService.update");
        return metadata;
    }

    public void delete(String tenantId, String namespace, String key, String expectedVersion) {
        require(namespace, true);
        String canonical = SecretIdentifiers.key(key);
        var before = repository.find(tenantId, namespace, canonical).orElseThrow(() -> new HttpStatusException(HttpStatus.NOT_FOUND, "The secret does not exist."));
        if (!repository.delete(tenantId, namespace, canonical, expectedVersion)) conflict();
        record(AuditEvent.Action.DELETE, before.metadata(), "ManagedSecretService.delete");
    }

    public Map<String, Set<String>> inherited(String tenantId, String namespace) {
        require(namespace, false);
        Map<String, Set<String>> result = new LinkedHashMap<>();
        for (String candidate : configuration.namespaces(namespace)) {
            if (!allowed(candidate)) continue;
            var filter = new QueryFilter(QueryFilter.Field.NAMESPACE, QueryFilter.Op.EQUALS, candidate, null, null);
            Set<String> keys = new HashSet<>();
            for (int page = 1; ; page++) {
                var rows = search(tenantId, List.of(filter), page, 1000);
                keys.addAll(rows.stream().map(SecretMetadata::key).toList());
                if (rows.size() < 1000 || (long) page * 1000 >= rows.getTotal()) break;
            }
            if (!keys.isEmpty()) result.put(candidate, keys);
        }
        return result;
    }

    public Rotation rotate(String tenantId, String afterId, int size) {
        authorization.ifPresent(policy -> {
            if (!policy.isAdmin(policy.currentUser().orElse(null))) IdentityAuthorizationService.forbidden();
        });
        var batch = repository.rotationBatch(tenantId, cipher.activeKey(), afterId, size);
        List<EncryptedSecret> prepared = new ArrayList<>();
        for (var before : batch) {
            var original = before.metadata();
            var metadata = new SecretMetadata(original.tenantId(), original.namespace(), original.key(), original.description(), IdUtils.create(), original.createdAt(), Instant.ofEpochMilli(clock.millis()));
            prepared.add(cipher.encrypt(metadata, cipher.decrypt(original.tenantId(), original.namespace(), original.key(), before)));
        }
        int rotated = 0;
        for (int i = 0; i < batch.size(); i++) {
            if (repository.update(prepared.get(i), batch.get(i).metadata().version())) {
                rotated++;
                record(AuditEvent.Action.UPDATE, prepared.get(i).metadata(), "ManagedSecretService.rotate");
            }
        }
        var last = batch.isEmpty() ? null : batch.getLast().metadata();
        String next = batch.size() == size ? SecretIdentifiers.id(last.tenantId(), last.namespace(), last.key()) : null;
        return new Rotation(batch.size(), rotated, batch.size() - rotated, next);
    }

    private AccessScope scope() {
        return authorization.map(policy -> policy.scope(policy.currentUser().orElseThrow(() ->
            new HttpStatusException(HttpStatus.UNAUTHORIZED, "Authentication is required.")), false)).orElseGet(AccessScope::global);
    }

    private void require(String namespace, boolean write) {
        SecretIdentifiers.validate(null, namespace);
        authorization.ifPresent(policy -> policy.require(policy.currentUser().orElseThrow(() ->
            new HttpStatusException(HttpStatus.UNAUTHORIZED, "Authentication is required.")), write, namespace));
    }

    private boolean allowed(String namespace) {
        return authorization.map(policy -> policy.allows(policy.currentUser().orElse(null), false, namespace)).orElse(true);
    }

    private void record(AuditEvent.Action action, SecretMetadata metadata, String operation) {
        audit.ifPresent(service -> service.record(AuditEvent.Category.RESOURCE, action, AuditEvent.Resource.SECRET, metadata.tenantId(), metadata.namespace(),
            metadata.key(), PropagatedContext.getOrEmpty().find(Actor.class).orElse(null), AuditEvent.Outcome.SUCCESS, null, operation, AuditService.requestId(), null));
    }

    private static String description(String value) {
        if (value != null && value.length() > 2048) throw new IllegalArgumentException("Secret descriptions must contain at most 2048 characters.");
        return value;
    }

    private static void conflict() {
        throw new HttpStatusException(HttpStatus.CONFLICT, "The secret changed. Reload it before trying again.");
    }

    public record Rotation(int scanned, int rotated, int conflicts, String nextCursor) {
    }
}
