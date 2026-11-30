package io.kestra.jdbc.repository;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import io.kestra.core.identity.IdentityRepository;
import io.kestra.core.identity.LocalSession;
import io.kestra.core.identity.LocalUser;
import io.kestra.core.identity.LocalRole;
import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.core.utils.IdUtils;

import jakarta.inject.Inject;

import static org.assertj.core.api.Assertions.assertThat;

@KestraTest(startWorker = false, startWorkerController = false)
public abstract class AbstractJdbcIdentityRepositoryTest {
    @Inject
    IdentityRepository repository;
    @Inject
    io.kestra.jdbc.JooqDSLContextWrapper database;

    @Test
    void shouldNotOverwriteAnAccountWhenItsIdOrEmailAlreadyExists() {
        LocalUser user = user();
        assertThat(repository.create(user)).isTrue();
        assertThat(repository.create(new LocalUser(IdUtils.create(), user.email(), "Replacement", "salt", "hash2", "v2", false, false, user.createdAt()))).isFalse();
        assertThat(repository.create(new LocalUser(user.id(), "other-" + user.email(), "Replacement", "salt", "hash2", "v2", false, false, user.createdAt()))).isFalse();
        assertThat(repository.findByEmail(user.email())).contains(user);
        assertThat(repository.findAll(1, 1)).hasSize(1);
    }

    @Test
    void shouldRejectExpiredRevokedAndOutdatedSessions() {
        LocalUser user = user();
        repository.create(user);
        Instant now = Instant.now();
        String token = IdUtils.create();
        repository.createSession(new LocalSession(token, user.id(), user.authVersion(), now.plusSeconds(600)));
        assertThat(repository.findSessionUser(token, now)).contains(user);
        assertThat(repository.findSessionUser(token, now.plusSeconds(600))).isEmpty();

        LocalUser changed = new LocalUser(user.id(), user.email(), user.name(), "new-salt", "new-hash", "new-version", false, false, user.createdAt());
        assertThat(repository.update(changed, user.authVersion())).isTrue();
        assertThat(repository.findSessionUser(token, now)).isEmpty();
        assertThat(repository.update(user, user.authVersion())).isFalse();
        assertThat(repository.findById(user.id())).contains(changed);

        String current = IdUtils.create();
        repository.createSession(new LocalSession(current, user.id(), changed.authVersion(), now.plusSeconds(600)));
        assertThat(repository.findSessionUser(current, now)).contains(changed);
        repository.deleteSession(current);
        assertThat(repository.findSessionUser(current, now)).isEmpty();
    }

    @Test
    void shouldRefuseSessionsForDisabledAccounts() {
        LocalUser user = user();
        repository.create(user);
        String token = IdUtils.create();
        repository.createSession(new LocalSession(token, user.id(), user.authVersion(), Instant.now().plusSeconds(600)));
        LocalUser disabled = new LocalUser(user.id(), user.email(), user.name(), user.passwordSalt(), user.passwordHash(), user.authVersion(), false, true, user.createdAt());
        repository.update(disabled, user.authVersion());
        assertThat(repository.findSessionUser(token, Instant.now())).isEmpty();
    }

    @ParameterizedTest(name = "concurrent unique account claim, same id: {0}")
    @ValueSource(booleans = {true, false})
    void shouldAllowOnlyOneConcurrentAccountClaim(boolean sameId) throws InterruptedException, ExecutionException, TimeoutException {
        LocalUser first = user();
        LocalUser second = new LocalUser(sameId ? first.id() : IdUtils.create(), sameId ? "other-" + first.email() : first.email(),
            "Competing account", "other-salt", "other-hash", "other-version", false, false, first.createdAt());
        var start = new CountDownLatch(1);
        try (var executor = Executors.newFixedThreadPool(2)) {
            var firstResult = executor.submit(() -> {start.await(); return repository.create(first);});
            var secondResult = executor.submit(() -> {start.await(); return repository.create(second);});
            start.countDown();
            boolean firstCreated = firstResult.get(10, TimeUnit.SECONDS);
            boolean secondCreated = secondResult.get(10, TimeUnit.SECONDS);
            assertThat(firstCreated).isNotEqualTo(secondCreated);
            LocalUser winner = firstCreated ? first : second;
            assertThat(repository.findById(winner.id())).contains(winner);
            assertThat(repository.findByEmail(winner.email())).contains(winner);
        }
    }

    @Test
    void shouldApplyOnlyOneConcurrentCredentialUpdate() throws InterruptedException, ExecutionException, TimeoutException {
        LocalUser original = user();
        repository.create(original);
        LocalUser first = new LocalUser(original.id(), original.email(), "First update", "salt1", "hash1", "version1", false, true, original.createdAt());
        LocalUser second = new LocalUser(original.id(), original.email(), "Second update", "salt2", "hash2", "version2", false, false, original.createdAt());
        String token = IdUtils.create();
        repository.createSession(new LocalSession(token, original.id(), original.authVersion(), Instant.now().plusSeconds(600)));
        var start = new CountDownLatch(1);
        try (var executor = Executors.newFixedThreadPool(2)) {
            var firstResult = executor.submit(() -> {start.await(); return repository.update(first, original.authVersion());});
            var secondResult = executor.submit(() -> {start.await(); return repository.update(second, original.authVersion());});
            start.countDown();
            boolean firstUpdated = firstResult.get(10, TimeUnit.SECONDS);
            boolean secondUpdated = secondResult.get(10, TimeUnit.SECONDS);
            assertThat(firstUpdated).isNotEqualTo(secondUpdated);
            assertThat(repository.findById(original.id())).contains(firstUpdated ? first : second);
            assertThat(repository.findSessionUser(token, Instant.now())).isEmpty();
        }
    }

    @Test
    void shouldKeepSessionsSeparateEvenWhenAccountsHaveTheSameCredentialVersion() {
        LocalUser first = user();
        LocalUser next = user();
        LocalUser second = new LocalUser(next.id(), next.email(), next.name(), next.passwordSalt(), next.passwordHash(), first.authVersion(), false, false, next.createdAt());
        repository.create(first);
        repository.create(second);
        Instant now = Instant.now();
        String firstToken = IdUtils.create();
        String secondToken = IdUtils.create();
        repository.createSession(new LocalSession(firstToken, first.id(), first.authVersion(), now.plusSeconds(600)));
        repository.createSession(new LocalSession(secondToken, second.id(), second.authVersion(), now.plusSeconds(600)));
        assertThat(repository.findSessionUser(firstToken, now)).contains(first);
        assertThat(repository.findSessionUser(secondToken, now)).contains(second);
        repository.deleteSession(firstToken);
        assertThat(repository.findSessionUser(firstToken, now)).isEmpty();
        assertThat(repository.findSessionUser(secondToken, now)).contains(second);
    }

    @Test
    void shouldDeleteExpiredSessionsAtTheExactCutoffWithoutDeletingLiveSessions() {
        LocalUser user = user();
        repository.create(user);
        Instant cutoff = Instant.parse("1990-01-01T00:00:00Z");
        String expired = IdUtils.create();
        String boundary = IdUtils.create();
        String live = IdUtils.create();
        repository.createSession(new LocalSession(expired, user.id(), user.authVersion(), cutoff.minusMillis(1)));
        repository.createSession(new LocalSession(boundary, user.id(), user.authVersion(), cutoff));
        repository.createSession(new LocalSession(live, user.id(), user.authVersion(), cutoff.plusMillis(1)));
        repository.deleteExpiredSessions(cutoff);
        assertThat(repository.findSessionUser(expired, cutoff.minusSeconds(60))).isEmpty();
        assertThat(repository.findSessionUser(boundary, cutoff.minusSeconds(60))).isEmpty();
        assertThat(repository.findSessionUser(live, cutoff)).contains(user);
        repository.deleteSession(live);
    }

    @Test
    void shouldBoundEachCleanupBatchAndAllowTheRemainderToBeReclaimed() {
        LocalUser user = user();
        repository.create(user);
        Instant cutoff = Instant.parse("2000-01-01T00:00:00Z");
        List<String> tokens = new ArrayList<>();
        for (int i = 0; i < 125; i++) {
            String token = IdUtils.create();
            tokens.add(token);
            repository.createSession(new LocalSession(token, user.id(), user.authVersion(), cutoff));
        }
        repository.deleteExpiredSessions(cutoff);
        assertThat(tokens.stream().filter(token -> repository.findSessionUser(token, cutoff.minusSeconds(1)).isPresent()).count()).isEqualTo(25);
        repository.deleteExpiredSessions(cutoff);
        assertThat(tokens.stream().filter(token -> repository.findSessionUser(token, cutoff.minusSeconds(1)).isPresent()).count()).isZero();
    }

    @Test
    void shouldReturnStableSortedPagesWithoutLosingOrRepeatingAccounts() {
        repository.create(user());
        repository.create(user());
        var all = repository.findAll(1, 1000);
        assertThat(all.stream().map(LocalUser::email).toList()).isSorted();
        List<LocalUser> paged = new ArrayList<>();
        for (int page = 1; paged.size() < all.getTotal(); page++) {
            var current = repository.findAll(page, 2);
            assertThat(current.getTotal()).isEqualTo(all.getTotal());
            assertThat(current).isNotEmpty();
            paged.addAll(current);
        }
        assertThat(paged).containsExactlyElementsOf(all);
    }

    private static LocalUser user() {
        String id = IdUtils.create();
        return new LocalUser(id, id.toLowerCase() + "@example.com", "Test account", "salt", "hash", IdUtils.create(), false, false,
            Instant.ofEpochMilli(Instant.now().toEpochMilli()));
    }

    @ParameterizedTest
    @org.junit.jupiter.params.provider.EnumSource(LocalRole.class)
    void shouldRoundTripRolesAndNamespaceGrantsInAccountsAndSessions(LocalRole role) {
        LocalUser original = user();
        LocalUser granted = new LocalUser(original.id(), original.email(), original.name(), original.passwordSalt(), original.passwordHash(),
            original.authVersion(), false, false, original.createdAt(), role, List.of("company.team", "company.team_2", "other-project"));
        assertThat(repository.create(granted)).isTrue();
        assertThat(repository.findById(granted.id())).contains(granted);
        assertThat(repository.findByEmail(granted.email())).contains(granted);
        assertThat(repository.findAll(1, 10000)).contains(granted);
        String token = IdUtils.create();
        repository.createSession(new LocalSession(token, granted.id(), granted.authVersion(), Instant.now().plusSeconds(600)));
        assertThat(repository.findSessionUser(token, Instant.now())).contains(granted);
    }

    @Test
    void shouldUpdateGrantsAtomicallyWithSessionRevocationAndRejectStalePermissionWrites() {
        LocalUser original = user();
        repository.create(original);
        String token = IdUtils.create();
        repository.createSession(new LocalSession(token, original.id(), original.authVersion(), Instant.now().plusSeconds(600)));
        LocalUser editor = new LocalUser(original.id(), original.email(), original.name(), original.passwordSalt(), original.passwordHash(),
            "permission-version", false, false, original.createdAt(), LocalRole.EDITOR, List.of("company.team"));
        assertThat(repository.update(editor, original.authVersion())).isTrue();
        assertThat(repository.findSessionUser(token, Instant.now())).isEmpty();
        assertThat(repository.update(original, original.authVersion())).isFalse();
        assertThat(repository.findById(original.id())).contains(editor);
    }

    @Test
    void shouldGiveLegacyAccountRowsTheLeastPrivilegedSchemaDefaults() {
        LocalUser legacy = user();
        database.transaction(config -> org.jooq.impl.DSL.using(config).insertInto(org.jooq.impl.DSL.table(org.jooq.impl.DSL.name("identity_users")))
            .columns(java.util.stream.Stream.of("id", "email", "name", "password_salt", "password_hash", "auth_version", "is_owner", "disabled", "created_at")
                .map(name -> org.jooq.impl.DSL.field(org.jooq.impl.DSL.name(name))).toList())
            .values(legacy.id(), legacy.email(), legacy.name(), legacy.passwordSalt(), legacy.passwordHash(), legacy.authVersion(), false, false, legacy.createdAt().toEpochMilli())
            .execute());
        assertThat(repository.findById(legacy.id())).contains(legacy);
    }
}
