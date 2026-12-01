package io.kestra.core.audit;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import io.kestra.core.events.Actor;
import io.kestra.core.identity.LocalRole;
import io.kestra.core.identity.LocalUser;
import io.kestra.core.serializers.JacksonMapper;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.micronaut.core.propagation.PropagatedContext;
import org.mockito.ArgumentCaptor;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.Mockito.*;

class AuditServiceTest {
    private final AuditRepository repository = mock(AuditRepository.class);
    private final SimpleMeterRegistry metrics = new SimpleMeterRegistry();
    private final Instant now = Instant.parse("2026-12-01T10:00:00Z");
    private final AuditService service = new AuditService(repository, metrics, Clock.fixed(now, ZoneOffset.UTC));

    @BeforeEach
    void acceptEvents() {
        when(repository.append(any())).thenReturn(true);
    }

    @Test
    void generatesUniqueServerIdsAndCapturesOnlyExplicitActorFields() throws Exception {
        record(new Actor("user", "127.0.0.1", "secret@example.com"));
        record(null);
        var events = events(2);
        assertThat(events.getFirst().timestamp()).isEqualTo(now);
        assertThat(events.getFirst().id()).isNotBlank().isNotEqualTo(events.getLast().id());
        assertThat(events.getFirst().userId()).isEqualTo("user");
        assertThat(events.getFirst().ipAddress()).isEqualTo("127.0.0.1");
        assertThat(events.getLast().userId()).isNull();
        assertThat(JacksonMapper.ofJson().writeValueAsString(events)).doesNotContain("secret@example.com");
    }

    @Test
    void boundsUntrustedIdentifiersBeforeStorage() {
        String huge = "x".repeat(5000);
        service.record(AuditEvent.Category.ACCESS, AuditEvent.Action.REQUEST, AuditEvent.Resource.OTHER, huge, huge, huge,
            new Actor(huge, huge, huge), AuditEvent.Outcome.DENIED, 403, huge, huge, null);
        AuditEvent event = events(1).getFirst();
        assertThat(event.tenantId()).hasSize(150);
        assertThat(event.namespace()).hasSize(150);
        assertThat(event.resourceId()).hasSize(2048);
        assertThat(event.userId()).hasSize(256);
        assertThat(event.ipAddress()).hasSize(64);
        assertThat(event.operation()).hasSize(256);
        assertThat(event.requestId()).hasSize(128);
    }

    @Test
    void persistenceFailureDoesNotFailOrRetryTheBusinessOperation() {
        when(repository.append(any())).thenThrow(new IllegalStateException("PasswordSecret1 token-secret"));
        assertThatCode(() -> record(null)).doesNotThrowAnyException();
        verify(repository, times(1)).append(any());
        assertThat(metrics.counter("kestra.audit.write.failures").count()).isEqualTo(1);
    }

    @Test
    void persistenceErrorMessagesExcludeExceptionPayloads() {
        var logger = (ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory.getLogger(AuditService.class);
        var appender = new ch.qos.logback.core.read.ListAppender<ch.qos.logback.classic.spi.ILoggingEvent>();
        appender.start();
        logger.addAppender(appender);
        try {
            when(repository.append(any())).thenThrow(new IllegalStateException("PasswordSecret1 TokenSecret1"));
            record(null);
            assertThat(appender.list).hasSize(1).allSatisfy(entry -> {
                assertThat(entry.getFormattedMessage()).contains("could not be persisted", "IllegalStateException").doesNotContain("PasswordSecret1", "TokenSecret1");
                assertThat(entry.getThrowableProxy()).isNull();
            });
        } finally {
            logger.detachAppender(appender);
            appender.stop();
        }
    }

    @ParameterizedTest
    @EnumSource(LocalRole.class)
    void accountSnapshotsContainPermissionsWithoutCredentials(LocalRole role) throws Exception {
        LocalUser before = user("subject", LocalRole.VIEWER, List.of("old"), false);
        LocalUser after = user("subject", role, List.of("new", "new.child"), true);
        try (var ignored = PropagatedContext.getOrEmpty().plus(new Actor("background", "10.0.0.1", "private"))
            .plus(new AuditContext("request-1")).propagate()) {
            service.account(AuditEvent.Action.UPDATE, user("administrator", LocalRole.ADMIN, List.of("*"), false), before, after, true);
        }
        AuditEvent event = events(1).getFirst();
        assertThat(event.userId()).isEqualTo("administrator");
        assertThat(event.ipAddress()).isEqualTo("10.0.0.1");
        assertThat(event.resourceId()).isEqualTo("subject");
        assertThat(event.requestId()).isEqualTo("request-1");
        assertThat(event.accountChange().before().namespaces()).containsExactly("old");
        assertThat(event.accountChange().after()).isEqualTo(new AuditEvent.AccountState(role, after.namespaces(), true));
        assertThat(event.accountChange().passwordChanged()).isTrue();
        assertThat(JacksonMapper.ofJson().writeValueAsString(event)).doesNotContain("secret-email", "secret-name", "secret-salt", "secret-hash", "secret-version", "passwordSalt", "passwordHash", "authVersion");
    }

    @Test
    void backgroundMetadataCarriesTheCapturedActorAndRequestId() {
        try (var ignored = PropagatedContext.getOrEmpty().plus(new Actor("scheduler", null, null)).plus(new AuditContext("job")).propagate()) {
            service.metadata(AuditEvent.Resource.KV, "tenant", "team", "key", false);
            service.metadata(AuditEvent.Resource.NAMESPACE_FILE, "tenant", "team", "/file", true);
        }
        var events = events(2);
        assertThat(events).extracting(AuditEvent::action).containsExactly(AuditEvent.Action.UPDATE, AuditEvent.Action.DELETE);
        assertThat(events).allSatisfy(event -> {
            assertThat(event.userId()).isEqualTo("scheduler");
            assertThat(event.requestId()).isEqualTo("job");
            assertThat(event.outcome()).isEqualTo(AuditEvent.Outcome.SUCCESS);
            assertThat(event.accountChange()).isNull();
        });
        assertThat(AuditService.requestId()).isNull();
    }

    @Test
    void accountCreationAndSystemImportRepresentMissingPreviousState() {
        service.account(AuditEvent.Action.CREATE, null, null, user("imported", LocalRole.ADMIN, List.of("*"), false), false);
        AuditEvent event = events(1).getFirst();
        assertThat(event.userId()).isNull();
        assertThat(event.accountChange().before()).isNull();
        assertThat(event.accountChange().passwordChanged()).isFalse();
    }

    @Test
    void permissionSnapshotsAreImmutableAndBounded() {
        List<String> source = new ArrayList<>(List.of("team"));
        var snapshot = new AuditEvent.AccountState(LocalRole.EDITOR, source, false);
        source.add("other");
        assertThat(snapshot.namespaces()).containsExactly("team");
        assertThatCode(() -> snapshot.namespaces().add("bad")).isInstanceOf(UnsupportedOperationException.class);
        assertThat(new AuditEvent.AccountState(LocalRole.VIEWER, null, false).namespaces()).isEmpty();
        var longState = new AuditEvent.AccountState(LocalRole.VIEWER, java.util.Collections.nCopies(101, "x".repeat(151)), false);
        assertThat(longState.namespaces()).hasSize(100).allSatisfy(value -> assertThat(value).hasSize(150));
    }

    private void record(Actor actor) {
        service.record(AuditEvent.Category.OPERATION, AuditEvent.Action.REQUEST, AuditEvent.Resource.FLOW, "main", "team", "flow",
            actor, AuditEvent.Outcome.SUCCESS, 200, "FlowController.create", "request", null);
    }

    private List<AuditEvent> events(int count) {
        var captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(repository, times(count)).append(captor.capture());
        return captor.getAllValues();
    }

    private static LocalUser user(String id, LocalRole role, List<String> grants, boolean disabled) {
        return new LocalUser(id, "secret-email", "secret-name", "secret-salt", "secret-hash", "secret-version", false, disabled, Instant.EPOCH, role, grants);
    }
}
