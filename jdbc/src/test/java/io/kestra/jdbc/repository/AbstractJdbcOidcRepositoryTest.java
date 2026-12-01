package io.kestra.jdbc.repository;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.kestra.core.identity.ExternalIdentity;
import io.kestra.core.identity.IdentityRepository;
import io.kestra.core.identity.LocalRole;
import io.kestra.core.identity.LocalSession;
import io.kestra.core.identity.LocalUser;
import io.kestra.core.identity.OidcFlow;
import io.kestra.core.identity.OidcRepository;
import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.core.utils.Hashing;
import io.kestra.core.utils.IdUtils;

import jakarta.inject.Inject;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@KestraTest(startWorker = false, startWorkerController = false)
public abstract class AbstractJdbcOidcRepositoryTest {
    private static final Instant NOW = Instant.parse("2026-12-01T10:00:00Z");
    @Inject OidcRepository oidc;
    @Inject IdentityRepository users;
    @Inject io.kestra.jdbc.JooqDSLContextWrapper database;

    @ParameterizedTest
    @EnumSource(OidcFlow.Mode.class)
    void shouldRoundTripAndConsumeEachFlowExactlyOnce(OidcFlow.Mode mode) {
        var flow = flow(mode, NOW.plusSeconds(60));
        oidc.createFlow(flow);
        assertThat(oidc.consumeFlow(flow.stateHash(), flow.browserHash(), flow.providerId(), NOW)).contains(flow);
        assertThat(oidc.consumeFlow(flow.stateHash(), flow.browserHash(), flow.providerId(), NOW)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"browser", "provider", "state", "provider-case", "browser-case"})
    void shouldNotConsumeAFlowForAnotherBrowserOrProvider(String mismatch) {
        var flow = flow(OidcFlow.Mode.LOGIN, NOW.plusSeconds(60));
        oidc.createFlow(flow);
        assertThat(oidc.consumeFlow(mismatch.equals("state") ? "wrong" : flow.stateHash(),
            mismatch.equals("browser") ? "wrong" : mismatch.equals("browser-case") ? flow.browserHash().toUpperCase() : flow.browserHash(),
            mismatch.equals("provider") ? "wrong" : mismatch.equals("provider-case") ? flow.providerId().toUpperCase() : flow.providerId(), NOW)).isEmpty();
        assertThat(oidc.consumeFlow(flow.stateHash(), flow.browserHash(), flow.providerId(), NOW)).contains(flow);
    }

    @ParameterizedTest
    @ValueSource(longs = {-1, 0, 1})
    void shouldRejectFlowsAtAndAfterTheirExactExpiry(long deltaMillis) {
        var flow = flow(OidcFlow.Mode.LOGIN, NOW);
        oidc.createFlow(flow);
        var result = oidc.consumeFlow(flow.stateHash(), flow.browserHash(), flow.providerId(), NOW.plusMillis(deltaMillis));
        assertThat(result.isPresent()).isEqualTo(deltaMillis < 0);
    }

    @Test
    void shouldNeverOverwriteAnExistingChallenge() {
        var flow = flow(OidcFlow.Mode.LOGIN, NOW.plusSeconds(60));
        oidc.createFlow(flow);
        assertThatThrownBy(() -> oidc.createFlow(new OidcFlow(flow.stateHash(), "replacement", flow.providerId(), "changed", "changed", flow.expiresAt(),
            OidcFlow.Mode.LINK, "attacker", "v", "session", "configuration", "/changed"))).isInstanceOf(RuntimeException.class);
        assertThat(oidc.consumeFlow(flow.stateHash(), flow.browserHash(), flow.providerId(), NOW)).contains(flow);
    }

    @Test
    void shouldAllowOnlyOneConcurrentCallbackToConsumeTheChallenge() throws Exception {
        var flow = flow(OidcFlow.Mode.LOGIN, NOW.plusSeconds(60));
        oidc.createFlow(flow);
        var ready = new CountDownLatch(8);
        var start = new CountDownLatch(1);
        try (var pool = Executors.newFixedThreadPool(8)) {
            var results = new ArrayList<java.util.concurrent.Future<Boolean>>();
            for (int i = 0; i < 8; i++) results.add(pool.submit(() -> {
                ready.countDown();
                if (!start.await(10, TimeUnit.SECONDS)) throw new IllegalStateException("The test callbacks did not start.");
                return oidc.consumeFlow(flow.stateHash(), flow.browserHash(), flow.providerId(), NOW).isPresent();
            }));
            assertThat(ready.await(10, TimeUnit.SECONDS)).isTrue(); start.countDown();
            int consumed = 0;
            for (var result : results) if (result.get(30, TimeUnit.SECONDS)) consumed++;
            assertThat(consumed).isEqualTo(1);
        }
    }

    @ParameterizedTest
    @EnumSource(LocalRole.class)
    void shouldLinkAndUnlinkAtomicallyWhilePreservingPermissionsAndRevokingSessions(LocalRole role) {
        var user = user(role, false, false);
        String oldToken = IdUtils.create();
        users.createSession(new LocalSession(oldToken, user.id(), user.authVersion(), NOW.plusSeconds(3600)));
        var binding = binding(user.id(), "Subject'_%\\Case", "company");
        var linked = oidc.link(binding, user.authVersion()).orElseThrow();
        assertThat(oidc.findIdentity(binding.issuer(), binding.subject())).contains(binding);
        assertThat(linked.authVersion()).isNotEqualTo(user.authVersion());
        assertThat(users.findSessionUser(oldToken, NOW)).isEmpty();
        assertThat(linked.role()).isEqualTo(role);
        assertThat(linked.namespaces()).isEqualTo(user.namespaces());
        assertThat(linked.passwordHash()).isEqualTo(user.passwordHash());
        assertThat(linked.passwordSalt()).isEqualTo(user.passwordSalt());
        String linkedToken = IdUtils.create();
        users.createSession(new LocalSession(linkedToken, user.id(), linked.authVersion(), NOW.plusSeconds(3600)));
        assertThat(users.findSessionUser(linkedToken, NOW)).contains(linked);
        var unlinked = oidc.unlink(user.id(), binding.id(), linked.authVersion()).orElseThrow();
        assertThat(unlinked.authVersion()).isNotEqualTo(linked.authVersion());
        assertThat(oidc.findIdentity(binding.issuer(), binding.subject())).isEmpty();
        assertThat(users.findSessionUser(linkedToken, NOW)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"owner", "disabled", "stale", "missing"})
    void shouldRejectUnavailableAccountsWithoutCreatingBindingsOrRotatingCredentials(String unavailable) {
        var user = user(LocalRole.VIEWER, unavailable.equals("owner"), unavailable.equals("disabled"));
        var binding = binding(unavailable.equals("missing") ? "missing" : user.id(), "subject", "company");
        assertThat(oidc.link(binding, unavailable.equals("stale") ? "stale" : user.authVersion())).isEmpty();
        assertThat(oidc.findIdentity(binding.issuer(), binding.subject())).isEmpty();
        assertThat(users.findById(user.id())).contains(user);
    }

    @Test
    void shouldNotBindTheSameProviderSubjectToTwoAccountsOrSilentlyReplaceAProviderBinding() {
        var first = user(LocalRole.EDITOR, false, false);
        var second = user(LocalRole.VIEWER, false, false);
        var binding = binding(first.id(), "subject", "company");
        var linked = oidc.link(binding, first.authVersion()).orElseThrow();
        assertThat(oidc.link(new ExternalIdentity(binding.issuer(), binding.subject(), "alias", second.id(), NOW), second.authVersion())).isEmpty();
        assertThat(oidc.link(new ExternalIdentity(binding.issuer(), "another-subject", "company", first.id(), NOW), linked.authVersion())).isEmpty();
        assertThat(oidc.findIdentity(binding.issuer(), binding.subject())).contains(binding);
        assertThat(users.findById(second.id())).contains(second);
        assertThat(users.findById(first.id())).contains(linked);
    }

    @ParameterizedTest
    @ValueSource(strings = {"wrong-user", "stale-version", "missing-binding", "disabled", "owner"})
    void shouldNotRemoveABindingWithAnUnauthorizedOrStaleRequest(String mismatch) {
        var user = user(LocalRole.VIEWER, false, false);
        var binding = binding(user.id(), "subject", "company");
        var linked = oidc.link(binding, user.authVersion()).orElseThrow();
        if (mismatch.equals("disabled") || mismatch.equals("owner")) {
            var updated = new LocalUser(linked.id(), linked.email(), linked.name(), linked.passwordSalt(), linked.passwordHash(), linked.authVersion(),
                mismatch.equals("owner"), mismatch.equals("disabled"), linked.createdAt(), linked.role(), linked.namespaces());
            assertThat(users.update(updated, linked.authVersion())).isTrue();
            if (mismatch.equals("owner")) database.transaction(config -> org.jooq.impl.DSL.using(config)
                .update(org.jooq.impl.DSL.table(org.jooq.impl.DSL.name("identity_users"))).set(org.jooq.impl.DSL.field(org.jooq.impl.DSL.name("is_owner"), Boolean.class), true)
                .where(org.jooq.impl.DSL.field(org.jooq.impl.DSL.name("id"), String.class).eq(user.id())).execute());
        }
        assertThat(oidc.unlink(mismatch.equals("wrong-user") ? "other" : user.id(), mismatch.equals("missing-binding") ? "missing" : binding.id(),
            mismatch.equals("stale-version") ? "stale" : linked.authVersion())).isEmpty();
        assertThat(oidc.findIdentity(binding.issuer(), binding.subject())).contains(binding);
    }

    @Test
    void shouldKeepIssuerAndSubjectCaseSensitiveAcrossDatabaseCollations() {
        String issuer = "https://idp.example/" + IdUtils.create();
        var first = user(LocalRole.VIEWER, false, false);
        var second = user(LocalRole.VIEWER, false, false);
        var a = new ExternalIdentity(issuer, "Subject", "company", first.id(), NOW);
        var b = new ExternalIdentity(issuer, "subject", "company", second.id(), NOW);
        assertThat(oidc.link(a, first.authVersion())).isPresent();
        assertThat(oidc.link(b, second.authVersion())).isPresent();
        assertThat(oidc.findIdentity(issuer, "Subject")).contains(a);
        assertThat(oidc.findIdentity(issuer, "subject")).contains(b);
        assertThat(oidc.findIdentity(issuer.toUpperCase(), "Subject")).isEmpty();
    }

    @Test
    void shouldPageOnlyTheCallersBindingsWithStableTotalsAndTieOrdering() {
        var user = user(LocalRole.VIEWER, false, false);
        var first = binding(user.id(), "first", "first");
        var second = binding(user.id(), "second", "second");
        var linked = oidc.link(first, user.authVersion()).orElseThrow();
        oidc.link(second, linked.authVersion()).orElseThrow();
        var expected = java.util.stream.Stream.of(first, second).sorted(java.util.Comparator.comparing(ExternalIdentity::id)).toList();
        assertThat(oidc.findByUser(user.id(), 1, 1)).containsExactly(expected.getFirst());
        assertThat(oidc.findByUser(user.id(), 2, 1)).containsExactly(expected.getLast());
        var empty = oidc.findByUser(user.id(), 3, 1);
        assertThat(empty).isEmpty(); assertThat(empty.getTotal()).isEqualTo(2);
        assertThat(oidc.findByUser("someone-else", 1, 1000)).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({"0,1", "-1,1", "1,0", "1,-1", "1,1001", "2147483647,1000"})
    void shouldRejectInvalidPagingBeforeQuerying(int page, int size) {
        assertThatThrownBy(() -> oidc.findByUser("user", page, size)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void shouldBoundCleanupAndPreserveUnexpiredChallenges() {
        List<OidcFlow> expired = new ArrayList<>();
        for (int i = 0; i < 101; i++) {var flow = flow(OidcFlow.Mode.LOGIN, Instant.ofEpochMilli(Long.MIN_VALUE + 1000 + i)); expired.add(flow); oidc.createFlow(flow);}
        var live = flow(OidcFlow.Mode.LOGIN, NOW.plusSeconds(60)); oidc.createFlow(live);
        oidc.deleteExpiredFlows(NOW);
        var remaining = database.transactionResult(config -> org.jooq.impl.DSL.using(config).fetchCount(
            org.jooq.impl.DSL.table(org.jooq.impl.DSL.name("identity_oidc_flows")), org.jooq.impl.DSL.field(org.jooq.impl.DSL.name("state_hash"), String.class).in(expired.stream().map(OidcFlow::stateHash).toList())));
        assertThat(remaining).isEqualTo(1);
        assertThat(oidc.consumeFlow(live.stateHash(), live.browserHash(), live.providerId(), NOW)).contains(live);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void shouldAllowOnlyOneConcurrentBindingAndRollBackTheLosingAccountsCredentialChanges(boolean sameAccount) throws Exception {
        var first = user(LocalRole.EDITOR, false, false);
        var second = sameAccount ? first : user(LocalRole.VIEWER, false, false);
        var one = binding(first.id(), "subject", "company");
        var two = new ExternalIdentity(one.issuer(), sameAccount ? "other-subject" : one.subject(), sameAccount ? "partner" : "company", second.id(), NOW);
        var ready = new CountDownLatch(2);
        var start = new CountDownLatch(1);
        try (var pool = Executors.newFixedThreadPool(2)) {
            var a = pool.submit(() -> {ready.countDown(); assertThat(start.await(10, TimeUnit.SECONDS)).isTrue(); return oidc.link(one, first.authVersion());});
            var b = pool.submit(() -> {ready.countDown(); assertThat(start.await(10, TimeUnit.SECONDS)).isTrue(); return oidc.link(two, second.authVersion());});
            assertThat(ready.await(10, TimeUnit.SECONDS)).isTrue();
            start.countDown();
            var resultA = a.get(15, TimeUnit.SECONDS);
            var resultB = b.get(15, TimeUnit.SECONDS);
            assertThat(List.of(resultA, resultB).stream().filter(java.util.Optional::isPresent).count()).isEqualTo(1);
            LocalUser winner = resultA.orElseGet(resultB::orElseThrow);
            assertThat(users.findById(winner.id())).contains(winner);
            assertThat(oidc.findByUser(winner.id(), 1, 25)).hasSize(1);
            if (!sameAccount) {
                LocalUser loser = resultA.isPresent() ? second : first;
                assertThat(users.findById(loser.id())).contains(loser);
                assertThat(oidc.findByUser(loser.id(), 1, 25)).isEmpty();
            }
        }
    }

    private LocalUser user(LocalRole role, boolean owner, boolean disabled) {
        String id = IdUtils.create();
        var user = new LocalUser(id, id.toLowerCase() + "@example.com", "User", "salt", "hash", IdUtils.create(), owner, disabled, NOW, role, List.of("team"));
        assertThat(users.create(user)).isTrue(); return user;
    }

    private ExternalIdentity binding(String userId, String subject, String provider) {
        return new ExternalIdentity("https://idp.example/" + IdUtils.create(), subject, provider, userId, NOW);
    }

    private OidcFlow flow(OidcFlow.Mode mode, Instant expires) {
        return new OidcFlow(Hashing.sha256Hex(IdUtils.create()), Hashing.sha256Hex(IdUtils.create()), "company" + IdUtils.create().toLowerCase(), "nonce", "verifier",
            expires, mode, OidcFlow.Mode.LINK == mode ? "user" : null, OidcFlow.Mode.LINK == mode ? "version" : null, OidcFlow.Mode.LINK == mode ? "session" : null, "configuration", "/main/flows?x=1#tab");
    }
}
