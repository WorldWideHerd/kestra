package io.kestra.webserver.services.identity;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.stream.Stream;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.ArgumentCaptor;

import io.kestra.core.identity.IdentityRepository;
import io.kestra.core.identity.LocalSession;
import io.kestra.core.identity.LocalUser;
import io.kestra.core.exceptions.ValidationErrorException;
import io.kestra.core.utils.AuthUtils;
import io.kestra.core.utils.Hashing;
import io.kestra.webserver.configuration.CookiesConfiguration;
import io.kestra.webserver.services.BasicAuthService;

import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.cookie.Cookies;
import io.micronaut.http.cookie.SameSite;
import io.micronaut.http.exceptions.HttpStatusException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatObject;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class IdentityServiceTest {
    private static final String PASSWORD = "TestPassword1";
    private static final Instant NOW = Instant.parse("2026-11-30T10:00:00Z");
    private final IdentityRepository repository = mock(IdentityRepository.class);
    private final BasicAuthService legacy = mock(BasicAuthService.class);
    private IdentityService identity;

    @BeforeEach
    void setUp() {
        identity = new IdentityService(repository, legacy, new IdentityConfiguration(true, Duration.ofHours(8)),
            new CookiesConfiguration(true), Clock.fixed(NOW, ZoneOffset.UTC));
    }

    @Test
    void shouldNormalizeAndHashTheFirstAccountAndRejectACompetingSetup() {
        when(repository.create(any())).thenReturn(true, false);
        LocalUser owner = identity.initialize(" Owner@Example.com ", PASSWORD);
        assertThat(owner.id()).isEqualTo(IdentityService.OWNER_ID);
        assertThat(owner.email()).isEqualTo("owner@example.com");
        assertThat(owner.owner()).isTrue();
        assertThat(owner.passwordHash()).isNotEqualTo(PASSWORD);
        assertThat(AuthUtils.matches(owner.passwordSalt(), PASSWORD, owner.passwordHash())).isTrue();
        assertStatus(() -> identity.initialize("attacker@example.com", PASSWORD), HttpStatus.CONFLICT);

        IdentityService otherNode = new IdentityService(repository, legacy, new IdentityConfiguration(true, Duration.ofHours(8)),
            new CookiesConfiguration(true), Clock.fixed(NOW, ZoneOffset.UTC));
        assertStatus(() -> otherNode.initialize("attacker@example.com", PASSWORD), HttpStatus.CONFLICT);
    }

    @Test
    void shouldStoreOnlyTheSessionHashAndEnforceItsExpiryAndCookieFlags() {
        LocalUser user = user();
        HttpRequest<?> request = mock(HttpRequest.class);
        Cookies cookies = mock(Cookies.class);
        when(request.getCookies()).thenReturn(cookies);
        when(request.getHeaders()).thenReturn(HttpRequest.GET("/").getHeaders());
        var response = identity.signIn(request, user, HttpResponse.noContent());
        var cookie = response.getCookies().findCookie(IdentityService.SESSION_COOKIE).orElseThrow();
        var saved = ArgumentCaptor.forClass(LocalSession.class);
        verify(repository).createSession(saved.capture());
        assertThat(saved.getValue().tokenHash()).isEqualTo(Hashing.sha256Hex(cookie.getValue()));
        assertThat(saved.getValue().expiresAt()).isEqualTo(NOW.plus(Duration.ofHours(8)));
        assertThat(saved.getValue().authVersion()).isEqualTo(user.authVersion());
        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.isSecure()).isTrue();
        assertThat(cookie.getSameSite()).contains(SameSite.Strict);
        when(repository.findSessionUser(saved.getValue().tokenHash(), NOW)).thenReturn(Optional.of(user));
        when(cookies.findCookie(IdentityService.SESSION_COOKIE)).thenReturn(Optional.of(cookie));
        assertThat(identity.authenticate(request)).contains(user);
        verify(repository).findSessionUser(saved.getValue().tokenHash(), NOW);
    }

    @Test
    void shouldLimitFailedLoginsAndClearFailuresAfterASuccess() {
        LocalUser user = user();
        when(repository.findByEmail(user.email())).thenReturn(Optional.of(user));
        var request = HttpRequest.GET("/");
        for (int i = 0; i < 9; i++) {
            assertThat(identity.login(request, user.email(), "wrong")).isEmpty();
        }
        assertThat(identity.login(request, user.email().toUpperCase(), PASSWORD)).contains(user);
        for (int i = 0; i < 10; i++) {
            assertThat(identity.login(request, user.email(), "wrong")).isEmpty();
        }
        assertStatus(() -> identity.login(request, user.email(), PASSWORD), HttpStatus.TOO_MANY_REQUESTS);
    }

    @Test
    void shouldReserveLoginAttemptsBeforeCheckingPasswordsWhenRequestsRunInParallel() throws InterruptedException {
        var entered = new CountDownLatch(10);
        var release = new CountDownLatch(1);
        var lookups = new AtomicInteger();
        when(repository.findByEmail("unknown@example.com")).thenAnswer(_ -> {
            if (lookups.incrementAndGet() <= 10) {
                entered.countDown();
                release.await(10, TimeUnit.SECONDS);
            }
            return Optional.empty();
        });
        var request = HttpRequest.GET("/");
        try (var executor = Executors.newFixedThreadPool(10)) {
            try {
                for (int i = 0; i < 10; i++) {
                    executor.submit(() -> identity.login(request, "unknown@example.com", "wrong"));
                }
                assertThat(entered.await(10, TimeUnit.SECONDS)).isTrue();
                assertStatus(() -> identity.login(request, "unknown@example.com", "wrong"), HttpStatus.TOO_MANY_REQUESTS);
            } finally {
                release.countDown();
            }
        }
    }

    @ParameterizedTest(name = "invalid password case {index}")
    @MethodSource("invalidPasswords")
    void shouldRejectInvalidPasswordsWithoutPersistingAnAccount(String password) {
        assertThatThrownBy(() -> identity.createUser("member@example.com", "Member", password))
            .isInstanceOf(ValidationErrorException.class);
        verify(repository, never()).create(any());
    }

    @ParameterizedTest(name = "invalid email case {index}")
    @MethodSource("invalidEmails")
    void shouldRejectInvalidEmailsWithoutPersistingAnAccount(String email) {
        assertThatThrownBy(() -> identity.createUser(email, "Member", PASSWORD))
            .isInstanceOf(ValidationErrorException.class);
        verify(repository, never()).create(any());
    }

    @ParameterizedTest(name = "invalid name case {index}")
    @MethodSource("invalidNames")
    void shouldRejectInvalidNamesWithoutPersistingAnAccount(String name) {
        assertThatThrownBy(() -> identity.createUser("member@example.com", name, PASSWORD))
            .isInstanceOf(ValidationErrorException.class);
        verify(repository, never()).create(any());
    }

    @ParameterizedTest(name = "password length boundary {index}")
    @MethodSource("validPasswords")
    void shouldAcceptThePasswordLengthBoundariesAndKeepNewAccountsUnprivileged(String password) {
        when(repository.create(any())).thenReturn(true);
        LocalUser created = identity.createUser(" Member@Example.com ", " Member ", password);
        assertThat(created.email()).isEqualTo("member@example.com");
        assertThat(created.name()).isEqualTo("Member");
        assertThat(created.owner()).isFalse();
        assertThat(created.disabled()).isFalse();
        assertThat(AuthUtils.matches(created.passwordSalt(), password, created.passwordHash())).isTrue();
    }

    @Test
    void shouldRejectAStalePasswordChangeWithoutOverwritingTheNewerCredentialVersion() {
        LocalUser user = user();
        when(repository.update(any(), any())).thenReturn(false);
        assertStatus(() -> identity.changePassword(user, PASSWORD, "UpdatedPassword2"), HttpStatus.CONFLICT);
        verify(repository).update(any(), org.mockito.ArgumentMatchers.eq(user.authVersion()));
        verify(repository, never()).createSession(any());
    }

    @Test
    void shouldKeepLoginFailuresForDifferentAccountsSeparate() {
        LocalUser user = user();
        when(repository.findByEmail(user.email())).thenReturn(Optional.of(user));
        var request = HttpRequest.GET("/");
        for (int i = 0; i < 10; i++) {
            assertThat(identity.login(request, "unknown@example.com", "wrong")).isEmpty();
        }
        assertStatus(() -> identity.login(request, "unknown@example.com", "wrong"), HttpStatus.TOO_MANY_REQUESTS);
        assertThat(identity.login(request, user.email(), PASSWORD)).contains(user);
    }

    @Test
    void shouldImportLegacyCredentialsOnceAndPreserveTheChangedOwnerPasswordOnAnotherNode() {
        var legacyCredentials = BasicAuthService.SaltedBasicAuthCredentials.salt(null, "Owner@Example.com", PASSWORD);
        var saved = new AtomicReference<LocalUser>();
        when(legacy.credentials()).thenReturn(legacyCredentials);
        when(repository.findById(IdentityService.OWNER_ID)).thenAnswer(_ -> Optional.ofNullable(saved.get()));
        when(repository.create(any())).thenAnswer(call -> saved.compareAndSet(null, call.getArgument(0)));
        assertThat(identity.isInitialized()).isTrue();
        assertThat(saved.get().email()).isEqualTo("owner@example.com");
        assertThat(saved.get().passwordHash()).isEqualTo(legacyCredentials.getPassword());
        assertThat(saved.get().passwordSalt()).isEqualTo(legacyCredentials.getSalt());

        LocalUser owner = saved.get();
        String salt = AuthUtils.generateSalt();
        saved.set(new LocalUser(owner.id(), owner.email(), owner.name(), salt, AuthUtils.hashPassword(salt, "ChangedOwnerPassword2"), "changed-version", true, false, owner.createdAt()));
        when(repository.findByEmail(owner.email())).thenAnswer(_ -> Optional.of(saved.get()));
        var otherNode = new IdentityService(repository, legacy, new IdentityConfiguration(true, Duration.ofHours(8)), new CookiesConfiguration(true));
        assertThat(otherNode.login(HttpRequest.GET("/"), owner.email(), "ChangedOwnerPassword2")).contains(saved.get());
        assertThat(otherNode.login(HttpRequest.GET("/"), owner.email(), PASSWORD)).isEmpty();
        verify(legacy, times(1)).credentials();
        verify(repository, times(1)).create(any());
    }

    @ParameterizedTest
    @CsvSource({"false,false,false,false", "false,true,false,true", "true,false,false,true", "true,true,false,true", "false,,false,false", "true,,false,true", "false,,true,true", "true,,true,true", "false,false,true,false"})
    void shouldCreateEachAuthenticationCookieOnceWithTheRequiredSecurePolicy(boolean forceSecure, Boolean configured, boolean requestSecure, boolean expected) {
        var service = new IdentityService(repository, legacy, new IdentityConfiguration(true, Duration.ofHours(8)), new CookiesConfiguration(configured), Clock.fixed(NOW, ZoneOffset.UTC));
        HttpRequest<?> request = mock(HttpRequest.class);
        var browserCookies = mock(Cookies.class);
        when(request.getCookies()).thenReturn(browserCookies);
        when(request.getHeaders()).thenReturn(HttpRequest.GET("/").getHeaders());
        when(request.getUri()).thenReturn(java.net.URI.create("http://kestra.example/"));
        when(request.isSecure()).thenReturn(requestSecure);
        var response = service.signIn(request, user(), HttpResponse.noContent(), forceSecure);
        for (String name : java.util.List.of(IdentityService.SESSION_COOKIE, BasicAuthService.BASIC_AUTH_FLAG_COOKIE_NAME, BasicAuthService.BASIC_AUTH_COOKIE_NAME)) {
            var cookie = response.getCookies().findCookie(name).orElseThrow();
            assertThat(cookie.isSecure()).as(name).isEqualTo(expected);
            assertThat(cookie.getSameSite()).contains(SameSite.Strict);
            assertThat(response.getHeaders().getAll("Set-Cookie").stream().filter(value -> value.startsWith(name + "=")).count()).isEqualTo(1);
        }
    }

    private static Stream<String> invalidPasswords() {
        return Stream.of(null, "", "Aa12345", "nouppercase1", "NOLOWERCASE1", "NoDigitsHere", "Aa1" + "x".repeat(254));
    }

    private static Stream<String> invalidEmails() {
        return Stream.of(null, "", "   ", "missing-at.example.com", "@example.com", "member@", "member name@example.com", "member:colon@example.com", "x".repeat(257) + "@example.com");
    }

    private static Stream<String> invalidNames() {
        return Stream.of(null, "", "   ", "x".repeat(257));
    }

    private static Stream<String> validPasswords() {
        return Stream.of("Aa123456", "Aa1" + "x".repeat(253));
    }

    private static LocalUser user() {
        String salt = AuthUtils.generateSalt();
        return new LocalUser("member", "member@example.com", "Member", salt, AuthUtils.hashPassword(salt, PASSWORD), "version", false, false, NOW);
    }

    private static void assertStatus(Runnable action, HttpStatus status) {
        assertThatThrownBy(action::run).isInstanceOfSatisfying(HttpStatusException.class,
            error -> assertThatObject(error.getStatus()).isEqualTo(status));
    }
}
