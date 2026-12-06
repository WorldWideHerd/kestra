package io.kestra.jdbc.repository;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.kestra.core.audit.AuditEvent;
import io.kestra.core.audit.AuditQuery;
import io.kestra.core.audit.AuditRepository;
import io.kestra.core.audit.AuditContext;
import io.kestra.core.events.Actor;
import io.kestra.core.identity.LocalRole;
import io.kestra.core.models.kv.PersistedKvMetadata;
import io.kestra.core.models.namespaces.files.NamespaceFileMetadata;
import io.kestra.core.repositories.KvMetadataRepositoryInterface;
import io.kestra.core.repositories.NamespaceFileMetadataRepositoryInterface;
import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.core.utils.IdUtils;

import jakarta.inject.Inject;
import io.micronaut.core.propagation.PropagatedContext;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@KestraTest(startWorker = false, startWorkerController = false)
public abstract class AbstractJdbcAuditRepositoryTest {
    @Inject
    AuditRepository repository;
    @Inject KvMetadataRepositoryInterface kv;
    @Inject NamespaceFileMetadataRepositoryInterface files;
    private String tenant;
    private final Instant base = Instant.parse("2026-12-01T10:00:00Z");

    @BeforeEach
    void isolateTenant() {
        tenant = IdUtils.create();
    }

    @Test
    void shouldKeepMachineCredentialAttributionOnMetadataMutationsAcrossDatabaseEngines() throws Exception {
        try (var ignored = PropagatedContext.getOrEmpty().plus(new Actor("sa_ci", "127.0.0.1", null, "token-id")).propagate()) {
            kv.save(PersistedKvMetadata.builder().tenantId(tenant).namespace("audit.team").name("machine").description("PrivateDescription1").build());
        }
        var events = repository.find(tenant, AuditQuery.all(), 1, 25);
        assertThat(events).hasSize(1).allSatisfy(event -> {
            assertThat(event.userId()).isEqualTo("sa_ci");
            assertThat(event.credentialId()).isEqualTo("token-id");
        });
        assertThat(io.kestra.core.serializers.JacksonMapper.ofJson().writeValueAsString(events)).doesNotContain("PrivateDescription1");
    }

    @Test
    void metadataWritesAndDeletesAuditIdentifiersAcrossDatabaseEngines() throws Exception {
        try (var ignored = PropagatedContext.getOrEmpty().plus(new Actor("metadata-actor", "127.0.0.1", "private"))
            .plus(new AuditContext("metadata-request")).propagate()) {
            var value = kv.save(PersistedKvMetadata.builder().tenantId(tenant).namespace("audit.team").name("key").description("PrivateDescription1").build());
            kv.delete(value);
            var file = files.save(NamespaceFileMetadata.builder().tenantId(tenant).namespace("audit.team").path("/file.txt").size(100L).build());
            files.save(file.toDeleted());
        }
        var result = repository.find(tenant, AuditQuery.all(), 1, 25);
        assertThat(result).hasSize(4);
        assertThat(result).allSatisfy(event -> {
            assertThat(event.userId()).isEqualTo("metadata-actor");
            assertThat(event.requestId()).isEqualTo("metadata-request");
            assertThat(event.namespace()).isEqualTo("audit.team");
            assertThat(event.outcome()).isEqualTo(AuditEvent.Outcome.SUCCESS);
        });
        assertThat(result).filteredOn(e -> AuditEvent.Resource.KV == e.resource()).extracting(AuditEvent::action)
            .containsExactlyInAnyOrder(AuditEvent.Action.UPDATE, AuditEvent.Action.DELETE);
        assertThat(result).filteredOn(e -> AuditEvent.Resource.NAMESPACE_FILE == e.resource()).extracting(AuditEvent::action)
            .containsExactlyInAnyOrder(AuditEvent.Action.UPDATE, AuditEvent.Action.DELETE);
        assertThat(io.kestra.core.serializers.JacksonMapper.ofJson().writeValueAsString(result)).doesNotContain("PrivateDescription1", "private");
    }

    @Test
    void roundTripsPermissionsAndAllMetadataWithoutOverwritingDuplicateIds() {
        AuditEvent first = event("id", base, "team", "User", "flow");
        assertThat(repository.append(first)).isTrue();
        assertThat(repository.append(event("id", base.plusSeconds(10), "changed", "other", "replacement"))).isFalse();
        assertThat(repository.find(tenant, AuditQuery.all(), 1, 25)).containsExactly(first);
        assertThat(repository.find(tenant, AuditQuery.all(), 1, 25).getTotal()).isEqualTo(1);
    }

    @ParameterizedTest
    @ValueSource(strings = {"actor", "namespace", "child", "category", "action", "resource", "resourceId", "outcome", "from", "to", "range", "combined"})
    void appliesEachFilterToBothRowsAndTotal(String filter) {
        repository.append(event("match", base, "team.child", "Actor", "Flow"));
        repository.append(new AuditEvent(tenant + "-other", base.plusSeconds(1), tenant, AuditEvent.Category.ACCESS, AuditEvent.Action.REQUEST,
            AuditEvent.Resource.KV, "other", "key", "other", null, AuditEvent.Outcome.DENIED, 403, null, null, null));
        AuditQuery query = new AuditQuery(filter.equals("from") || filter.equals("range") ? base : null,
            filter.equals("to") || filter.equals("range") ? base.plusMillis(1) : null,
            filter.equals("actor") || filter.equals("combined") ? "Actor" : null,
            filter.equals("namespace") || filter.equals("combined") ? "team" : filter.equals("child") ? "team.child" : null,
            filter.equals("category") || filter.equals("combined") ? AuditEvent.Category.ACCOUNT : null,
            filter.equals("action") || filter.equals("combined") ? AuditEvent.Action.UPDATE : null,
            filter.equals("resource") || filter.equals("combined") ? AuditEvent.Resource.ACCOUNT : null,
            filter.equals("resourceId") || filter.equals("combined") ? "Flow" : null,
            filter.equals("outcome") || filter.equals("combined") ? AuditEvent.Outcome.SUCCESS : null);
        var result = repository.find(tenant, query, 1, 25);
        if (filter.equals("from")) {
            assertThat(result).hasSize(2);
            assertThat(result.getTotal()).isEqualTo(2);
        } else {
            assertThat(result).extracting(AuditEvent::id).containsExactly(tenant + "-match");
            assertThat(result.getTotal()).isEqualTo(1);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"actor-case", "id-case", "namespace-case", "sibling", "parent", "empty-range", "before", "after", "wrong-tenant", "all-must-match"})
    void doesNotMatchCaseVariantsSiblingsOrOutOfRangeEvents(String filter) {
        repository.append(event("match", base, "team.child", "Actor", "Flow"));
        var query = new AuditQuery(filter.equals("after") ? base.plusMillis(1) : filter.equals("empty-range") ? base.minusMillis(1) : null,
            filter.equals("before") || filter.equals("empty-range") ? base : null,
            filter.equals("actor-case") ? "actor" : filter.equals("all-must-match") ? "Actor" : null,
            switch (filter) {case "namespace-case" -> "Team"; case "sibling" -> "team.chi"; case "parent" -> "team.child.grandchild"; default -> null;},
            null, null, null, filter.equals("id-case") ? "flow" : null,
            filter.equals("all-must-match") ? AuditEvent.Outcome.DENIED : null);
        var result = repository.find(filter.equals("wrong-tenant") ? "another" : tenant, query, 1, 25);
        assertThat(result).isEmpty();
        assertThat(result.getTotal()).isZero();
    }

    @ParameterizedTest
    @ValueSource(strings = {"team_%", "team%", "team_", "a'b", "a\\b", "x OR 1=1 --"})
    void identifiersAreLiteralParametersIncludingLikeWildcards(String value) {
        repository.append(event("literal", base, value + ".child", value, value));
        repository.append(event("decoy", base, "teamXX.child", "different", "different"));
        var query = new AuditQuery(null, null, value, value, null, null, null, value, null);
        assertThat(repository.find(tenant, query, 1, 25)).extracting(AuditEvent::id).containsExactly(tenant + "-literal");
    }

    @Test
    void stablePaginationUsesDescendingTimeAndIdAndRetainsTotalOnEmptyPages() {
        repository.append(event("a", base, "team", null, null));
        repository.append(event("b", base, "team", null, null));
        repository.append(event("c", base.minusMillis(1), "team", null, null));
        assertThat(repository.find(tenant, AuditQuery.all(), 1, 1)).extracting(AuditEvent::id).containsExactly(tenant + "-b");
        assertThat(repository.find(tenant, AuditQuery.all(), 2, 1)).extracting(AuditEvent::id).containsExactly(tenant + "-a");
        assertThat(repository.find(tenant, AuditQuery.all(), 3, 1)).extracting(AuditEvent::id).containsExactly(tenant + "-c");
        var empty = repository.find(tenant, AuditQuery.all(), 4, 1);
        assertThat(empty).isEmpty();
        assertThat(empty.getTotal()).isEqualTo(3);
    }

    @Test
    void nanosecondFilterBoundsPreserveHalfOpenSemanticsForStoredMilliseconds() {
        repository.append(event("at", base, "team", null, null));
        assertThat(repository.find(tenant, new AuditQuery(base.plusNanos(1), null, null, null, null, null, null, null, null), 1, 25)).isEmpty();
        assertThat(repository.find(tenant, new AuditQuery(null, base.plusNanos(1), null, null, null, null, null, null, null), 1, 25)).hasSize(1);
    }

    @ParameterizedTest
    @CsvSource({"0,1", "-1,10", "1,0", "1,-1", "1,1001", "2147483647,1000"})
    void rejectsInvalidPagingAndOverflow(int page, int size) {
        assertThatThrownBy(() -> repository.find(tenant, AuditQuery.all(), page, size)).isInstanceOf(IllegalArgumentException.class);
    }

    @ParameterizedTest
    @EnumSource(AuditEvent.Outcome.class)
    void roundTripsEveryOutcomeWithNullableMetadata(AuditEvent.Outcome outcome) {
        var event = new AuditEvent(tenant + "-nullable", base, tenant, AuditEvent.Category.OPERATION, AuditEvent.Action.REQUEST, AuditEvent.Resource.OTHER,
            null, null, null, null, outcome, null, null, null, null);
        repository.append(event);
        assertThat(repository.find(tenant, AuditQuery.all(), 1, 1000)).containsExactly(event);
    }

    @Test
    void nullAndMainTenantsRemainSeparate() {
        String actor = IdUtils.create();
        repository.append(new AuditEvent(IdUtils.create(), base, null, AuditEvent.Category.ACCESS, AuditEvent.Action.REQUEST,
            AuditEvent.Resource.OTHER, null, null, actor, null, AuditEvent.Outcome.DENIED, null, null, null, null));
        var query = new AuditQuery(null, null, actor, null, null, null, null, null, null);
        assertThat(repository.find(null, query, 1, 25)).hasSize(1);
        assertThat(repository.find("main", query, 1, 25)).isEmpty();
    }

    @Test
    void concurrentDuplicateWritersAppendExactlyOnce() throws Exception {
        var event = event("concurrent", base, "team", "actor", "id");
        var ready = new CountDownLatch(8);
        var start = new CountDownLatch(1);
        try (var pool = Executors.newFixedThreadPool(8)) {
            List<java.util.concurrent.Future<Boolean>> results = new ArrayList<>();
            for (int i = 0; i < 8; i++) results.add(pool.submit(() -> {
                ready.countDown();
                if (!start.await(10, TimeUnit.SECONDS)) throw new IllegalStateException("The writers did not start.");
                return repository.append(event);
            }));
            assertThat(ready.await(10, TimeUnit.SECONDS)).isTrue();
            start.countDown();
            int inserted = 0;
            for (var result : results) if (result.get(30, TimeUnit.SECONDS)) inserted++;
            assertThat(inserted).isEqualTo(1);
        }
        assertThat(repository.find(tenant, AuditQuery.all(), 1, 25)).containsExactly(event);
    }

    private AuditEvent event(String id, Instant timestamp, String namespace, String actor, String resourceId) {
        return new AuditEvent(tenant + "-" + id, timestamp, tenant, AuditEvent.Category.ACCOUNT, AuditEvent.Action.UPDATE,
            AuditEvent.Resource.ACCOUNT, namespace, resourceId, actor, "127.0.0.1", AuditEvent.Outcome.SUCCESS, 200, "IdentityService.update", "request-id",
            new AuditEvent.AccountChange(new AuditEvent.AccountState(LocalRole.VIEWER, List.of("old"), false),
                new AuditEvent.AccountState(LocalRole.EDITOR, List.of("new"), true), true));
    }
}
