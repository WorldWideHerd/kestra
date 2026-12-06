package io.kestra.core.audit;

import java.time.Clock;

import io.kestra.core.events.Actor;
import io.kestra.core.identity.LocalUser;
import io.kestra.core.utils.IdUtils;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.propagation.PropagatedContext;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@Singleton
@Requires(property = "kestra.server.identity.enabled", value = "true")
@Requires(property = "kestra.server.audit.enabled", notEquals = "false")
@Requires(property = "micronaut.security.enabled", notEquals = "true")
@Requires(beans = AuditRepository.class)
public class AuditService {
    private static final Logger LOG = LoggerFactory.getLogger(AuditService.class);
    private final AuditRepository repository;
    private final Clock clock;
    private final Counter failures;

    @Inject
    public AuditService(AuditRepository repository, MeterRegistry metrics) {
        this(repository, metrics, Clock.systemUTC());
    }

    AuditService(AuditRepository repository, MeterRegistry metrics, Clock clock) {
        this.repository = repository;
        this.clock = clock;
        this.failures = metrics.counter("kestra.audit.write.failures");
    }

    public void record(AuditEvent.Category category, AuditEvent.Action action, AuditEvent.Resource resource,
        String tenantId, String namespace, String resourceId, Actor actor, AuditEvent.Outcome outcome,
        Integer status, String operation, String requestId, AuditEvent.AccountChange change) {
        var event = new AuditEvent(IdUtils.create(), clock.instant(), limit(tenantId, 150), category, action, resource,
            limit(namespace, 150), limit(resourceId, 2048), actor == null ? null : limit(actor.userId(), 256),
            actor == null ? null : limit(actor.ipAddress(), 64), outcome, status, limit(operation, 256),
            limit(requestId, 128), change, actor == null ? null : limit(actor.credentialId(), 100));
        try {
            repository.append(event);
        } catch (RuntimeException failure) {
            failures.increment();
            LOG.error("Audit event '{}' could not be persisted ({}).", event.id(), failure.getClass().getName());
        }
    }

    public void account(AuditEvent.Action action, LocalUser administrator, LocalUser before, LocalUser after, boolean passwordChanged) {
        account(action, administrator, before, after, passwordChanged, "IdentityService." + action.name());
    }

    public void account(AuditEvent.Action action, LocalUser administrator, LocalUser before, LocalUser after, boolean passwordChanged, String operation) {
        Actor captured = PropagatedContext.getOrEmpty().find(Actor.class).orElse(null);
        Actor actor = administrator == null ? captured : new Actor(administrator.id(), captured == null ? null : captured.ipAddress(), null);
        LocalUser subject = after == null ? before : after;
        record(AuditEvent.Category.ACCOUNT, action, AuditEvent.Resource.ACCOUNT, "main", null, subject.id(), actor,
            AuditEvent.Outcome.SUCCESS, null, operation, requestId(),
            new AuditEvent.AccountChange(state(before), state(after), passwordChanged));
    }

    public static String requestId() {
        return PropagatedContext.getOrEmpty().find(AuditContext.class).map(AuditContext::requestId).orElse(null);
    }

    public void metadata(AuditEvent.Resource resource, String tenantId, String namespace, String id, boolean deleted) {
        record(AuditEvent.Category.RESOURCE, deleted ? AuditEvent.Action.DELETE : AuditEvent.Action.UPDATE, resource,
            tenantId, namespace, id, PropagatedContext.getOrEmpty().find(Actor.class).orElse(null), AuditEvent.Outcome.SUCCESS,
            null, "MetadataRepository.save", requestId(), null);
    }

    private static AuditEvent.AccountState state(LocalUser user) {
        return user == null ? null : new AuditEvent.AccountState(user.role(), user.namespaces(), user.disabled());
    }

    private static String limit(String value, int length) {
        return value == null ? null : value.substring(0, Math.min(value.length(), length));
    }
}
