package io.kestra.jdbc.repository;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.Callable;

import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.core.models.AccessScope;
import io.kestra.core.models.QueryFilter;
import io.kestra.core.secret.*;
import io.kestra.core.utils.IdUtils;
import org.jooq.impl.DSL;
import org.jooq.exception.IntegrityConstraintViolationException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import jakarta.inject.Inject;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

@KestraTest(startWorker = false, startWorkerController = false)
public abstract class AbstractJdbcManagedSecretRepositoryTest {
    @Inject ManagedSecretRepository repository;
    @Inject io.kestra.jdbc.JooqDSLContextWrapper database;
    private final String tenant = "t" + IdUtils.create().toLowerCase(java.util.Locale.ROOT);
    private final ManagedSecretCipher cipher = new ManagedSecretCipher(new ManagedSecretEncryptionConfiguration("test", Map.of("test", Base64.getEncoder().encodeToString(new byte[32]))));

    @ParameterizedTest @ValueSource(strings = {"company._internal", "company.-ops", "company._", "company.-", "company._internal.-ops", "company.-ops._internal"})
    void shouldSupportTheCoreNamespaceContractThroughoutPersistenceAndScopes(String namespace) {
        var stored = secret(namespace, "TOKEN", "private");
        assertThat(repository.create(stored)).isTrue();
        assertThat(repository.find(tenant, namespace, "token")).contains(stored);
        assertThat(cipher.decrypt(tenant, namespace, "TOKEN", repository.find(tenant, namespace, "TOKEN").orElseThrow())).isEqualTo("private");
        repository.create(secret(namespace + "sibling", "TOKEN", "sibling"));
        repository.create(secret(namespace + ".child", "TOKEN", "child"));
        var scope = AccessScope.namespaces(List.of(namespace));
        var rows = repository.search(tenant, scope, List.of(), 1, 100);
        assertThat(rows.getTotal()).isEqualTo(2);
        assertThat(rows).extracting(SecretMetadata::namespace).containsExactly(namespace, namespace + ".child");
        var exact = List.of(filter(QueryFilter.Field.NAMESPACE, QueryFilter.Op.EQUALS, namespace));
        assertThat(repository.search(tenant, scope, exact, 1, 100)).extracting(SecretMetadata::namespace).containsExactly(namespace);
        var after = secret(namespace, "TOKEN", "changed");
        assertThat(repository.update(after, stored.metadata().version())).isTrue();
        assertThat(repository.delete(tenant, namespace, "token", stored.metadata().version())).isFalse();
        assertThat(repository.delete(tenant, namespace, "token", after.metadata().version())).isTrue();
        assertThat(repository.find(tenant, namespace, "TOKEN")).isEmpty();
    }

    @ParameterizedTest @CsvSource({"false,TOKEN", "false,token", "true,TOKEN", "true,token"})
    void shouldReturnConflictWhenACollidingSecretIsDeletedBeforeTheFailureIsHandled(boolean recreate, String key) throws Exception {
        var original = secret("team", "TOKEN", "original");
        assertThat(repository.create(original)).isTrue();
        var collision = new CountDownLatch(1);
        var resume = new CountDownLatch(1);
        var intercepted = spy(database);
        doAnswer(invocation -> {
            try {
                return invocation.callRealMethod();
            } catch (IntegrityConstraintViolationException conflict) {
                collision.countDown();
                if (!resume.await(10, TimeUnit.SECONDS)) throw new IllegalStateException("Timed out waiting for the concurrent deletion.");
                throw conflict;
            }
        }).when(intercepted).transactionResult(org.mockito.ArgumentMatchers.<org.jooq.TransactionalCallable<Object>>any());
        var racing = new JdbcManagedSecretRepository(intercepted);
        var replacement = secret("team", "TOKEN", "replacement");
        var rejected = secret("team", key, "must-not-overwrite");
        try (var pool = Executors.newSingleThreadExecutor()) {
            var pending = pool.submit(() -> racing.create(rejected));
            try {
                assertThat(collision.await(10, TimeUnit.SECONDS)).isTrue();
                assertThat(repository.delete(tenant, "team", "TOKEN", original.metadata().version())).isTrue();
                assertThat(repository.find(tenant, "team", "TOKEN")).isEmpty();
                if (recreate) assertThat(repository.create(replacement)).isTrue();
            } finally { resume.countDown(); }
            assertThat(pending.get(20, TimeUnit.SECONDS)).isFalse();
            verify(intercepted, times(1)).transactionResult(org.mockito.ArgumentMatchers.<org.jooq.TransactionalCallable<Object>>any());
        }
        if (recreate) {
            assertThat(repository.find(tenant, "team", "TOKEN")).contains(replacement);
            assertThat(cipher.decrypt(tenant, "team", "TOKEN", repository.find(tenant, "team", "TOKEN").orElseThrow())).isEqualTo("replacement");
        } else {
            assertThat(repository.find(tenant, "team", "TOKEN")).isEmpty();
            assertThat(repository.create(rejected)).isTrue();
            assertThat(repository.find(tenant, "team", "TOKEN")).contains(rejected);
        }
    }

    @ParameterizedTest @ValueSource(strings = {"ciphertext", "key_id", "version"})
    void shouldNotHideNonDuplicateConstraintFailuresAsCreateConflicts(String field) {
        var valid = secret("team", "TOKEN", "private");
        var row = field.equals("version") ? new SecretMetadata(tenant, "team", "TOKEN", null, null, Instant.EPOCH, Instant.EPOCH) : valid.metadata();
        var invalid = new EncryptedSecret(row, field.equals("key_id") ? null : valid.keyId(), field.equals("ciphertext") ? null : valid.ciphertext());
        assertThatThrownBy(() -> repository.create(invalid)).isInstanceOf(IntegrityConstraintViolationException.class);
        assertThat(repository.find(tenant, "team", "TOKEN")).isEmpty();
        assertThat(repository.create(valid)).isTrue();
    }

    @Test
    void shouldStoreOnlyCiphertextAndRoundTripMaximumUnicodeValues() {
        var stored = secret("team", "TOKEN", "😀".repeat(16_384));
        assertThat(repository.create(stored)).isTrue();
        assertThat(repository.find(tenant, "team", "token")).contains(stored);
        assertThat(cipher.decrypt(tenant, "team", "TOKEN", repository.find(tenant, "team", "token").orElseThrow())).isEqualTo("😀".repeat(16_384));
        var raw = database.transactionResult(c -> DSL.using(c).selectFrom(DSL.table(DSL.name("managed_secrets")))
            .where(DSL.field(DSL.name("id")).eq(SecretIdentifiers.id(tenant, "team", "TOKEN"))).fetchOne().toString());
        assertThat(raw).doesNotContain("😀");
        assertThat(repository.search(tenant, AccessScope.global(), List.of(), 1, 100).getFirst()).isEqualTo(stored.metadata());
    }

    @Test
    void shouldTreatKeysAsCanonicalAndKeepTenantsAndNamespacesDistinct() {
        var stored = secret("team", "TOKEN", "value");
        assertThat(repository.create(stored)).isTrue();
        assertThat(repository.create(secret("team", "token", "other"))).isFalse();
        assertThat(repository.find("other", "team", "TOKEN")).isEmpty();
        assertThatIllegalArgumentException().isThrownBy(() -> repository.find(tenant.toUpperCase(java.util.Locale.ROOT), "team", "TOKEN"));
        assertThat(repository.find(tenant, "team.child", "TOKEN")).isEmpty();
        assertThatIllegalArgumentException().isThrownBy(() -> repository.find(tenant, "Team", "TOKEN"));
        var noTenant = new SecretMetadata(null, "n" + tenant, "TOKEN", null, "v", Instant.EPOCH, Instant.EPOCH);
        repository.create(cipher.encrypt(noTenant, "null-tenant"));
        assertThat(repository.find(null, noTenant.namespace(), "TOKEN")).isPresent();
        assertThat(repository.search(tenant, AccessScope.global(), List.of(), 1, 100).getTotal()).isEqualTo(1);
    }

    @ParameterizedTest @ValueSource(strings = {"create", "update", "delete"})
    void shouldAllowOnlyOneConcurrentWriteForTheSameVersion(String action) throws Exception {
        var original = secret("team", "TOKEN", "original");
        if (!action.equals("create")) repository.create(original);
        var tasks = new ArrayList<Callable<Boolean>>();
        for (int i = 0; i < 8; i++) tasks.add(() -> switch (action) {
            case "create" -> repository.create(secret("team", "TOKEN", "value"));
            case "update" -> repository.update(secret("team", "TOKEN", "value"), original.metadata().version());
            default -> repository.delete(tenant, "team", "TOKEN", original.metadata().version());
        });
        assertThat(race(tasks)).filteredOn(Boolean::booleanValue).hasSize(1);
    }

    @Test
    void shouldPreserveNewerWritesAgainstStaleUpdatesAndDeletes() {
        var before = secret("team", "TOKEN", "before");
        repository.create(before);
        var after = secret("team", "TOKEN", "after");
        assertThat(repository.update(after, before.metadata().version())).isTrue();
        assertThat(repository.update(before, before.metadata().version())).isFalse();
        assertThat(repository.delete(tenant, "team", "TOKEN", before.metadata().version())).isFalse();
        assertThat(repository.find(tenant, "team", "TOKEN")).contains(after);
        assertThat(repository.delete(tenant, "team", "TOKEN", after.metadata().version())).isTrue();
        assertThat(repository.find(tenant, "team", "TOKEN")).isEmpty();
    }

    @Test
    void shouldCompareVersionsCaseSensitivelyAcrossDatabaseCollations() {
        var original = secret("team", "TOKEN", "value");
        var before = new EncryptedSecret(new SecretMetadata(tenant, "team", "TOKEN", null, "AbCdEf", Instant.EPOCH, Instant.EPOCH), original.keyId(), original.ciphertext());
        repository.create(before);
        assertThat(repository.update(secret("team", "TOKEN", "other"), "abcdef")).isFalse();
        assertThat(repository.delete(tenant, "team", "TOKEN", "abcdef")).isFalse();
        assertThat(repository.find(tenant, "team", "TOKEN")).contains(before);
        assertThat(repository.delete(tenant, "team", "TOKEN", "AbCdEf")).isTrue();
    }

    @Test
    void shouldApplyScopeBeforeTotalsPaginationAndUserOrFilters() {
        for (String ns : List.of("team", "team.child", "team_2", "team-2", "teamevil", "other")) repository.create(secret(ns, "TOKEN", ns));
        var scope = AccessScope.namespaces(List.of("team"));
        var hostile = new QueryFilter(null, null, null, QueryFilter.Logical.OR, List.of(filter(QueryFilter.Field.NAMESPACE, QueryFilter.Op.EQUALS, "other"),
            filter(QueryFilter.Field.QUERY, QueryFilter.Op.EQUALS, "TOKEN")));
        var page = repository.search(tenant, scope, List.of(hostile), 1, 1);
        assertThat(page.getTotal()).isEqualTo(2);
        assertThat(page).extracting(SecretMetadata::namespace).containsExactly("team");
        assertThat(repository.search(tenant, scope, List.of(hostile), 2, 1)).extracting(SecretMetadata::namespace).containsExactly("team.child");
        assertThat(repository.search(tenant, scope, List.of(hostile), 3, 1)).isEmpty();
        assertThat(repository.search(tenant, AccessScope.denyAll(), List.of(), 1, 100).getTotal()).isZero();
        assertThat(repository.search(tenant, AccessScope.namespaces(List.of("Team")), List.of(), 1, 100)).isEmpty();
        assertThat(repository.search(tenant, AccessScope.namespaces(List.of("team_")), List.of(), 1, 100)).isEmpty();
    }

    @ParameterizedTest @CsvSource({"EQUALS,team,1", "NOT_EQUALS,team,2", "PREFIX,team,2", "STARTS_WITH,team,3", "ENDS_WITH,child,1", "CONTAINS,child,1", "REGEX,^team[.]child$,1", "IN,team,1", "NOT_IN,team,2"})
    void shouldSupportBoundNamespaceFilters(QueryFilter.Op op, String value, int expected) {
        for (String ns : List.of("team", "team.child", "teamevil")) repository.create(secret(ns, "TOKEN", "value"));
        assertThat(repository.search(tenant, AccessScope.global(), List.of(filter(QueryFilter.Field.NAMESPACE, op, value)), 1, 100).getTotal()).isEqualTo(expected);
    }

    @ParameterizedTest @CsvSource({"EQUALS,token,2", "NOT_EQUALS,token,1", "EQUALS,public,1", "EQUALS,%,0", "EQUALS,_,0", "EQUALS,'x'' OR 1=1 --',0"})
    void shouldSearchMetadataWithEscapedWildcardsAndBoundValues(QueryFilter.Op op, String value, int expected) {
        repository.create(secret("team", "TOKEN", "hidden"));
        repository.create(secret("team.child", "TOKEN", "hidden"));
        var row = secret("team", "OTHER", "hidden");
        repository.create(new EncryptedSecret(new SecretMetadata(tenant, "team", "OTHER", "public description", row.metadata().version(), Instant.EPOCH, Instant.EPOCH), row.keyId(), row.ciphertext()));
        assertThat(repository.search(tenant, AccessScope.global(), List.of(filter(QueryFilter.Field.QUERY, op, value)), 1, 100).getTotal()).isEqualTo(expected);
    }

    @Test
    void shouldRotateOnlyInactiveKeysInTheRequestedTenantUsingStableCursors() {
        var old = new ManagedSecretCipher(new ManagedSecretEncryptionConfiguration("old", Map.of("old", Base64.getEncoder().encodeToString(new byte[32]))));
        for (int i = 0; i < 5; i++) repository.create(old.encrypt(secret("team", "TOKEN" + i, "value").metadata(), "value"));
        repository.create(secret("team", "ACTIVE", "value"));
        var seen = new ArrayList<String>();
        String cursor = null;
        do {
            var batch = repository.rotationBatch(tenant, "test", cursor, 2);
            if (batch.isEmpty()) break;
            for (var row : batch) seen.add(row.metadata().key());
            var last = batch.getLast().metadata();
            cursor = SecretIdentifiers.id(last.tenantId(), last.namespace(), last.key());
        } while (true);
        assertThat(seen).hasSize(5).doesNotHaveDuplicates().doesNotContain("ACTIVE");
        assertThat(repository.rotationBatch("another", "test", null, 2)).isEmpty();
    }

    @ParameterizedTest @CsvSource({"0,10", "1,0", "1,1001", "2147483647,1000", "-1,10"})
    void shouldRejectInvalidPages(int page, int size) {
        assertThatIllegalArgumentException().isThrownBy(() -> repository.search(tenant, AccessScope.global(), List.of(), page, size));
    }

    @ParameterizedTest @ValueSource(strings = {"", "not-a-cursor", "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", "' OR 1=1"})
    void shouldRejectInvalidRotationCursors(String cursor) {
        assertThatIllegalArgumentException().isThrownBy(() -> repository.rotationBatch(tenant, "test", cursor, 10));
    }

    private EncryptedSecret secret(String namespace, String key, String value) {
        return cipher.encrypt(new SecretMetadata(tenant, namespace, SecretIdentifiers.key(key), null, IdUtils.create(), Instant.EPOCH, Instant.EPOCH), value);
    }

    private static QueryFilter filter(QueryFilter.Field field, QueryFilter.Op op, Object value) {
        return new QueryFilter(field, op, value, null, null);
    }

    private static List<Boolean> race(List<Callable<Boolean>> tasks) throws Exception {
        var ready = new CountDownLatch(tasks.size());
        var start = new CountDownLatch(1);
        try (var pool = Executors.newFixedThreadPool(tasks.size())) {
            var futures = tasks.stream().map(task -> pool.submit(() -> {
                ready.countDown();
                if (!start.await(10, TimeUnit.SECONDS)) throw new IllegalStateException("Timed out waiting for concurrent writes.");
                return task.call();
            })).toList();
            assertThat(ready.await(10, TimeUnit.SECONDS)).isTrue();
            start.countDown();
            var results = new ArrayList<Boolean>();
            for (var future : futures) results.add(future.get(20, TimeUnit.SECONDS));
            return results;
        }
    }
}
