package io.kestra.jdbc.repository;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import io.kestra.core.identity.*;
import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.core.utils.IdUtils;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import static org.assertj.core.api.Assertions.*;

@KestraTest(startWorker = false, startWorkerController = false)
public abstract class AbstractJdbcServiceAccountRepositoryTest {
    @Inject ServiceAccountRepository repository;
    private final Instant now = Instant.ofEpochMilli(1_800_000_000_000L);

    @ParameterizedTest @ValueSource(strings = {"company", "company._internal", "company.-ops", "*"})
    void shouldPersistAccountAndTokenPermissionsAndOnlyResolveTheExactCredential(String namespace) {
        var account = account(List.of(namespace));
        var token = token(account);
        assertThat(repository.issue(token, null, now)).isTrue();
        assertThat(repository.find(account.id())).contains(account);
        assertThat(repository.authenticate(token.tokenHash(), now)).contains(new ServiceAccountCredentials(account, token));
        assertThat(repository.authenticate(token.tokenHash().toUpperCase(java.util.Locale.ROOT), now)).isEmpty();
        assertThat(repository.credentials(account.id(), token.id(), now)).isPresent();
        assertThat(repository.credentials(account.id() + "x", token.id(), now)).isEmpty();
        assertThat(repository.token(account.id(), token.id())).contains(token);
        assertThat(repository.tokens(account.id(), 1, 1).getTotal()).isEqualTo(1);
        assertThat(repository.tokens(account.id(), 2, 1)).isEmpty();
    }

    @ParameterizedTest @ValueSource(longs = {-1, 0, 1, 599_999, 600_000, 600_001})
    void shouldEnforceExpiryAtTheExactMillisecond(long elapsed) {
        var account = account(List.of("company"));
        var token = token(account);
        repository.issue(token, null, now);
        assertThat(repository.authenticate(token.tokenHash(), now.plusMillis(elapsed)).isPresent()).isEqualTo(elapsed < 600_000);
    }

    @ParameterizedTest @ValueSource(strings = {"disable", "grants", "role", "delete"})
    void shouldInvalidateExistingTokensWhenTheAccountChanges(String action) {
        var account = account(List.of("company"));
        var token = token(account);
        repository.issue(token, null, now);
        if (action.equals("delete")) {
            assertThat(repository.delete(account.id(), "stale")).isFalse();
            assertThat(repository.delete(account.id(), account.version())).isTrue();
            assertThat(repository.tokens(account.id(), 1, 100)).isEmpty();
        } else {
            var updated = new LocalServiceAccount(account.id(), account.name(), account.description(),
                action.equals("role") ? LocalRole.VIEWER : account.role(), action.equals("grants") ? List.of("other") : account.namespaces(),
                action.equals("disable"), IdUtils.create(), account.createdAt(), now.plusSeconds(1));
            assertThat(repository.update(updated, "stale")).isFalse();
            assertThat(repository.update(updated, account.version())).isTrue();
            assertThat(repository.issue(token(updated), null, now)).isEqualTo(!updated.disabled());
            assertThat(repository.update(changed(updated, false), updated.version())).isTrue();
        }
        assertThat(repository.authenticate(token.tokenHash(), now)).isEmpty();
        assertThat(repository.credentials(account.id(), token.id(), now)).isEmpty();
        assertThat(repository.issue(token, null, now)).isFalse();
    }

    @Test
    void shouldRevokeOnlyTheRequestedAccountTokenAndKeepRevocationIdempotent() {
        var account = account(List.of("company"));
        var other = account(List.of("other"));
        var first = token(account);
        var second = token(account);
        repository.issue(first, null, now);
        repository.issue(second, null, now);
        assertThat(repository.revoke(other.id(), first.id(), now)).isFalse();
        assertThat(repository.revoke(account.id(), first.id(), now)).isTrue();
        assertThat(repository.revoke(account.id(), first.id(), now.plusSeconds(1))).isTrue();
        assertThat(repository.token(account.id(), first.id()).orElseThrow().revokedAt()).isEqualTo(now);
        assertThat(repository.authenticate(first.tokenHash(), now)).isEmpty();
        assertThat(repository.authenticate(second.tokenHash(), now)).isPresent();
    }

    @Test
    void shouldRollBackRevocationWhenTheReplacementInsertFails() {
        var account = account(List.of("company"));
        var first = token(account);
        var duplicate = token(account);
        repository.issue(first, null, now);
        repository.issue(duplicate, null, now);
        assertThatThrownBy(() -> repository.issue(duplicate, first.id(), now)).isInstanceOf(org.jooq.exception.IntegrityConstraintViolationException.class);
        assertThat(repository.authenticate(first.tokenHash(), now)).isPresent();
    }

    @ParameterizedTest @ValueSource(strings = {"revoke", "expire", "wrong-account", "old-version"})
    void shouldRejectRotationOfAnInactiveOrUnownedCredential(String action) {
        var account = account(List.of("company"));
        var token = token(account);
        repository.issue(token, null, now);
        Instant at = action.equals("expire") ? token.expiresAt() : now;
        if (action.equals("revoke")) repository.revoke(account.id(), token.id(), now);
        var selected = action.equals("wrong-account") ? account(List.of("other")) : account;
        if (action.equals("old-version")) {
            selected = changed(account, false);
            repository.update(selected, account.version());
        }
        assertThat(repository.issue(token(selected), token.id(), at)).isFalse();
    }

    @ParameterizedTest @ValueSource(strings = {"rotate", "revoke", "update", "delete"})
    void shouldKeepConcurrentRotationAndAccountChangesConsistent(String action) throws Exception {
        var account = account(List.of("company"));
        var first = token(account);
        var replacement = token(account);
        repository.issue(first, null, now);
        var ready = new CountDownLatch(2);
        var start = new CountDownLatch(1);
        try (var executor = Executors.newFixedThreadPool(2)) {
            var rotate = executor.submit(() -> { ready.countDown(); assertThat(start.await(10, TimeUnit.SECONDS)).isTrue(); return repository.issue(replacement, first.id(), now); });
            var mutate = executor.submit(() -> {
                ready.countDown(); assertThat(start.await(10, TimeUnit.SECONDS)).isTrue();
                return switch (action) {
                    case "rotate" -> repository.issue(token(account), first.id(), now);
                    case "revoke" -> repository.revoke(account.id(), first.id(), now);
                    case "update" -> repository.update(changed(account, true), account.version());
                    default -> repository.delete(account.id(), account.version());
                };
            });
            assertThat(ready.await(10, TimeUnit.SECONDS)).isTrue(); start.countDown();
            boolean rotated = rotate.get(15, TimeUnit.SECONDS);
            boolean mutated = mutate.get(15, TimeUnit.SECONDS);
            if (action.equals("rotate")) assertThat(List.of(rotated, mutated)).containsExactlyInAnyOrder(true, false);
            else assertThat(mutated).isTrue();
            assertThat(repository.authenticate(first.tokenHash(), now)).isEmpty();
            assertThat(repository.authenticate(replacement.tokenHash(), now).isPresent()).isEqualTo(rotated && !Set.of("update", "delete").contains(action));
        }
    }

    static Stream<Arguments> invalidPages() {
        return Stream.of(Arguments.of(0, 1), Arguments.of(-1, 1), Arguments.of(1, 0), Arguments.of(1, 1001), Arguments.of(Integer.MAX_VALUE, 1000));
    }

    @ParameterizedTest @ValueSource(strings = {"disable", "delete"})
    void shouldNeverLeaveAUsableCredentialWhenIssuanceRacesAccountRemoval(String action) throws Exception {
        var account = account(List.of("company"));
        var issued = token(account);
        var start = new CountDownLatch(1);
        try (var executor = Executors.newFixedThreadPool(2)) {
            var issue = executor.submit(() -> {start.await(); return repository.issue(issued, null, now);});
            var change = executor.submit(() -> {
                start.await();
                return action.equals("delete") ? repository.delete(account.id(), account.version()) : repository.update(changed(account, true), account.version());
            });
            start.countDown();
            issue.get(15, TimeUnit.SECONDS);
            assertThat(change.get(15, TimeUnit.SECONDS)).isTrue();
            assertThat(repository.authenticate(issued.tokenHash(), now)).isEmpty();
        }
    }

    @Test
    void shouldAllowOnlyOneReplacementAmongManyConcurrentRotations() throws Exception {
        var account = account(List.of("company"));
        var original = token(account);
        repository.issue(original, null, now);
        var replacements = Stream.generate(() -> token(account)).limit(8).toList();
        var ready = new CountDownLatch(replacements.size());
        var start = new CountDownLatch(1);
        try (var executor = Executors.newFixedThreadPool(replacements.size())) {
            var futures = replacements.stream().map(replacement -> executor.submit(() -> {
                ready.countDown(); start.await(); return repository.issue(replacement, original.id(), now);
            })).toList();
            assertThat(ready.await(10, TimeUnit.SECONDS)).isTrue(); start.countDown();
            int winners = 0;
            for (int i = 0; i < futures.size(); i++) {
                boolean won = futures.get(i).get(15, TimeUnit.SECONDS);
                if (won) winners++;
                assertThat(repository.authenticate(replacements.get(i).tokenHash(), now).isPresent()).isEqualTo(won);
            }
            assertThat(winners).isEqualTo(1);
            assertThat(repository.tokens(account.id(), 1, 100).getTotal()).isEqualTo(2);
            assertThat(repository.authenticate(original.tokenHash(), now)).isEmpty();
        }
    }

    @ParameterizedTest @MethodSource("invalidPages")
    void shouldRejectInvalidPaginationBeforeQuerying(int page, int size) {
        assertThatThrownBy(() -> repository.list(page, size)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> repository.tokens("unknown", page, size)).isInstanceOf(IllegalArgumentException.class);
    }

    private LocalServiceAccount account(List<String> grants) {
        var account = new LocalServiceAccount("sa_" + IdUtils.create(), "CI", "public", LocalRole.EDITOR, grants, false, IdUtils.create(), now, now);
        repository.create(account);
        return account;
    }

    private LocalServiceAccount changed(LocalServiceAccount account, boolean disabled) {
        return new LocalServiceAccount(account.id(), "Updated", null, LocalRole.VIEWER, List.of("other"), disabled, IdUtils.create(), now, now.plusSeconds(1));
    }

    private ServiceAccountToken token(LocalServiceAccount account) {
        return new ServiceAccountToken(IdUtils.create(), account.id(), "CI token", io.kestra.core.utils.Hashing.sha256Hex(IdUtils.create()), account.version(),
            Set.of(ApiTokenScope.READ, ApiTokenScope.WRITE), account.namespaces(), now, now.plusSeconds(600), null);
    }
}
