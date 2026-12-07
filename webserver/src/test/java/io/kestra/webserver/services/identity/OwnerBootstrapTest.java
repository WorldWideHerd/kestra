package io.kestra.webserver.services.identity;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.kestra.core.audit.AuditEvent;
import io.kestra.core.audit.AuditService;
import io.kestra.core.identity.IdentityRepository;
import io.kestra.core.identity.LocalRole;
import io.kestra.core.identity.LocalUser;
import io.kestra.core.utils.AuthUtils;
import io.kestra.webserver.configuration.CookiesConfiguration;
import io.kestra.webserver.services.BasicAuthService;

import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.exceptions.HttpStatusException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class OwnerBootstrapTest {
    private static final String EMAIL = "owner@example.com";
    private static final String PASSWORD = "BootstrapPassword1";
    private static final Instant NOW = Instant.parse("2026-12-07T00:00:00Z");
    private final IdentityRepository repository = mock(IdentityRepository.class);
    private final BasicAuthService legacy = mock(BasicAuthService.class);
    private final AuditService audit = mock(AuditService.class);
    private final AtomicReference<LocalUser> stored = new AtomicReference<>();

    @BeforeEach
    void setUp() {
        when(repository.findById(IdentityService.OWNER_ID)).thenAnswer(_ -> Optional.ofNullable(stored.get()));
        when(repository.findByEmail(EMAIL)).thenAnswer(_ -> Optional.ofNullable(stored.get()));
        when(repository.create(any())).thenAnswer(call -> stored.compareAndSet(null, call.getArgument(0)));
    }

    @Test
    void shouldCreateTheConfiguredOwnerBeforeAnyLoginOrSetupCheck() {
        var service = service(" Owner@Example.COM ", PASSWORD);
        service.bootstrapOwner();

        LocalUser owner = stored.get();
        assertThat(owner.id()).isEqualTo(IdentityService.OWNER_ID);
        assertThat(owner.email()).isEqualTo(EMAIL);
        assertThat(owner.name()).isEqualTo(EMAIL);
        assertThat(owner.owner()).isTrue();
        assertThat(owner.disabled()).isFalse();
        assertThat(owner.role()).isEqualTo(LocalRole.ADMIN);
        assertThat(owner.namespaces()).containsExactly("*");
        assertThat(owner.createdAt()).isEqualTo(NOW);
        assertThat(owner.authVersion()).isNotBlank();
        assertThat(owner.passwordSalt()).isNotBlank();
        assertThat(owner.passwordHash()).isNotEqualTo(PASSWORD);
        assertThat(AuthUtils.matches(owner.passwordSalt(), PASSWORD, owner.passwordHash())).isTrue();
        assertThat(service.isInitialized()).isTrue();
        assertThat(service.login(HttpRequest.GET("/"), EMAIL, PASSWORD)).contains(owner);
        assertThat(service.login(HttpRequest.GET("/"), EMAIL, "WrongPassword1")).isEmpty();
        verifyNoInteractions(legacy);
        verify(audit).account(AuditEvent.Action.CREATE, null, null, owner, false);
        verify(repository, times(1)).create(any());
    }

    @Test
    void shouldKeepPublicSetupAvailableOnlyWhenNoBootstrapCredentialsExist() {
        var service = service(null, null);
        service.bootstrapOwner();
        assertThat(service.isInitialized()).isFalse();
        assertThat(service.initialize(EMAIL, PASSWORD).owner()).isTrue();
        assertThat(service.isInitialized()).isTrue();
    }

    @Test
    void shouldRejectPublicSetupAfterConfiguredBootstrap() {
        var service = service(EMAIL, PASSWORD);
        service.bootstrapOwner();
        assertThatThrownBy(() -> service.initialize("attacker@example.com", "AttackerPassword1"))
                .isInstanceOfSatisfying(HttpStatusException.class, failure -> assertThat(failure.getStatus().getCode()).isEqualTo(HttpStatus.CONFLICT.getCode()));
        assertThat(stored.get().email()).isEqualTo(EMAIL);
        verify(repository, times(1)).create(any());
    }

    @ParameterizedTest(name = "invalid bootstrap case {index}")
    @MethodSource("invalidCredentials")
    void shouldFailBootstrapWithoutPersistingOrFallingBackToLegacyCredentials(String email, String password) {
        var service = service(email, password);
        for (int attempt = 0; attempt < 2; attempt++) {
            assertThatThrownBy(service::bootstrapOwner)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("KESTRA_OWNER_EMAIL")
                .hasMessageContaining("KESTRA_OWNER_PASSWORD")
                .hasNoCause();
        }
        assertThat(stored.get()).isNull();
        verify(repository, never()).create(any());
        verifyNoInteractions(legacy, audit);
    }

    @ParameterizedTest(name = "literal bootstrap password case {index}")
    @MethodSource("validPasswords")
    void shouldPreservePasswordBoundariesUnicodeAndSpecialCharacters(String password) {
        var service = service(EMAIL, password);
        service.bootstrapOwner();
        assertThat(service.login(HttpRequest.GET("/"), EMAIL, password)).contains(stored.get());
        assertThat(stored.get().toString()).doesNotContain(password);
        assertThat(new OwnerBootstrapConfiguration(EMAIL, password).toString()).doesNotContain(password, EMAIL);
    }

    @ParameterizedTest(name = "existing owner settings case {index}")
    @MethodSource("replacementCredentials")
    void shouldPreserveTheExistingOwnerAndChangedPasswordAcrossRestarts(String email, String password) {
        var initial = service(EMAIL, PASSWORD);
        initial.bootstrapOwner();
        LocalUser original = stored.get();
        String salt = AuthUtils.generateSalt();
        String updatedPassword = "ChangedPassword2";
        LocalUser changed = new LocalUser(original.id(), EMAIL, "Changed Name", salt,
            AuthUtils.hashPassword(salt, updatedPassword), "updated-version", true, false, original.createdAt());
        stored.set(changed);
        clearInvocations(repository, audit);

        var restarted = service(email, password);
        restarted.bootstrapOwner();
        assertThat(restarted.isInitialized()).isTrue();
        assertThat(stored.get()).isSameAs(changed);
        assertThat(restarted.login(HttpRequest.GET("/"), EMAIL, updatedPassword)).contains(changed);
        assertThat(restarted.login(HttpRequest.GET("/"), EMAIL, PASSWORD)).isEmpty();
        verify(repository, never()).create(any());
        verify(repository, never()).update(any(), any());
        verifyNoInteractions(legacy, audit);
    }

    @Test
    void shouldImportLegacyCredentialsWhenNoEnvironmentOwnerIsConfigured() {
        var credentials = BasicAuthService.SaltedBasicAuthCredentials.salt(null, EMAIL, PASSWORD);
        when(legacy.credentials()).thenReturn(credentials);
        var service = service(null, null);
        service.bootstrapOwner();
        assertThat(service.isInitialized()).isTrue();
        assertThat(stored.get().passwordHash()).isEqualTo(credentials.getPassword());
        assertThat(stored.get().passwordSalt()).isEqualTo(credentials.getSalt());
        assertThat(service.login(HttpRequest.GET("/"), EMAIL, PASSWORD)).contains(stored.get());
    }

    @Test
    void shouldFailClosedWhenLegacyConfigurationWasRejectedEvenIfOldCredentialsExist() {
        when(legacy.isManagedByConfig()).thenReturn(true);
        when(legacy.validationErrors()).thenReturn(List.of("invalid legacy credentials"));
        assertThatThrownBy(service(null, null)::bootstrapOwner)
            .isInstanceOf(IllegalStateException.class).hasMessageContaining("kestra.server.basic-auth");
        assertThat(stored.get()).isNull();
        verify(legacy, never()).credentials();
        verify(repository, never()).create(any());
    }

    @Test
    void shouldFailClosedWhenTheOwnerCannotBeCreatedInsteadOfOpeningSetup() {
        when(repository.create(any())).thenReturn(false);
        var service = service(EMAIL, PASSWORD);
        assertThatThrownBy(service::bootstrapOwner).isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("could not be created");
        assertThatThrownBy(service::isInitialized).isInstanceOf(IllegalStateException.class);
        verifyNoInteractions(audit);
    }

    @Test
    void shouldRetryBootstrapAfterARepositoryFailureWithoutCachingSuccess() {
        when(repository.create(any())).thenThrow(new IllegalStateException("database unavailable"))
            .thenAnswer(call -> stored.compareAndSet(null, call.getArgument(0)));
        var service = service(EMAIL, PASSWORD);
        assertThatThrownBy(service::bootstrapOwner).hasMessage("database unavailable");
        assertThat(stored.get()).isNull();
        verifyNoInteractions(audit);
        service.bootstrapOwner();
        assertThat(service.isInitialized()).isTrue();
        verify(audit, times(1)).account(AuditEvent.Action.CREATE, null, null, stored.get(), false);
    }

    @Test
    void shouldCreateOnlyOneOwnerWhenMultipleWebserversBootstrapConcurrently() throws Exception {
        int nodes = 4;
        var ready = new CountDownLatch(nodes);
        when(repository.create(any())).thenAnswer(call -> {
            ready.countDown();
            assertThat(ready.await(10, TimeUnit.SECONDS)).isTrue();
            return stored.compareAndSet(null, call.getArgument(0));
        });
        List<IdentityService> services = Stream.generate(() -> service(EMAIL, PASSWORD)).limit(nodes).toList();
        try (var executor = Executors.newFixedThreadPool(nodes)) {
            var results = services.stream().map(service -> executor.submit(service::isInitialized)).toList();
            for (var result : results) assertThat(result.get(15, TimeUnit.SECONDS)).isTrue();
        }
        assertThat(stored.get().owner()).isTrue();
        verify(audit, times(1)).account(AuditEvent.Action.CREATE, null, null, stored.get(), false);
        verifyNoInteractions(legacy);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void shouldNotReimportLegacyCredentialsOverAnExistingOwner(boolean legacyConfigured) {
        service(EMAIL, PASSWORD).bootstrapOwner();
        LocalUser owner = stored.get();
        clearInvocations(repository, audit);
        when(legacy.isManagedByConfig()).thenReturn(legacyConfigured);
        service(null, null).bootstrapOwner();
        assertThat(stored.get()).isSameAs(owner);
        verifyNoInteractions(legacy, audit);
        verify(repository, never()).create(any());
    }

    private IdentityService service(String email, String password) {
        return new IdentityService(repository, legacy, new IdentityConfiguration(true, Duration.ofHours(8)),
            new CookiesConfiguration(true), Clock.fixed(NOW, ZoneOffset.UTC), Optional.of(audit), Optional.empty(),
            new OwnerBootstrapConfiguration(email, password));
    }

    private static Stream<Arguments> invalidCredentials() {
        return Stream.of(
            Arguments.of(null, PASSWORD), Arguments.of(EMAIL, null), Arguments.of("", PASSWORD),
            Arguments.of(EMAIL, ""), Arguments.of("", ""), Arguments.of(" ", PASSWORD),
            Arguments.of("invalid", PASSWORD), Arguments.of("owner:bad@example.com", PASSWORD),
            Arguments.of("owner @example.com", PASSWORD), Arguments.of("a".repeat(245) + "@example.com", PASSWORD),
            Arguments.of(EMAIL, "Aa12345"), Arguments.of(EMAIL, "lowercase1"),
            Arguments.of(EMAIL, "UPPERCASE1"), Arguments.of(EMAIL, "NoNumbersHere"),
            Arguments.of(EMAIL, "Aa1" + "x".repeat(254))
        );
    }

    private static Stream<String> validPasswords() {
        return Stream.of("Aa123456", "Aa1" + "x".repeat(253), "Aa1!$:#\"'\\${NOT_AN_ENV_VAR}", "Aa1 فارسی 😀");
    }

    private static Stream<Arguments> replacementCredentials() {
        return Stream.of(Arguments.of(null, null), Arguments.of(EMAIL, PASSWORD),
            Arguments.of("replacement@example.com", "ReplacementPassword2"), Arguments.of("invalid", "weak"),
            Arguments.of(EMAIL, null));
    }
}
