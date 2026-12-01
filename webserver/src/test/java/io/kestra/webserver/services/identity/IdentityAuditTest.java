package io.kestra.webserver.services.identity;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import io.kestra.core.audit.AuditEvent;
import io.kestra.core.audit.AuditService;
import io.kestra.core.identity.IdentityRepository;
import io.kestra.core.identity.LocalRole;
import io.kestra.core.identity.LocalUser;
import io.kestra.core.utils.AuthUtils;
import io.kestra.core.utils.Hashing;
import io.kestra.webserver.configuration.CookiesConfiguration;
import io.kestra.webserver.services.BasicAuthService;

import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.http.cookie.Cookies;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.*;

class IdentityAuditTest {
    private static final String PASSWORD = "AuditPassword1";
    private final IdentityRepository repository = mock(IdentityRepository.class);
    private final AuditService audit = mock(AuditService.class);
    private final BasicAuthService legacy = mock(BasicAuthService.class);
    private final String salt = AuthUtils.generateSalt();
    private final LocalUser user = new LocalUser("subject", "subject@example.com", "Subject", salt, AuthUtils.hashPassword(salt, PASSWORD), "version", false, false, Instant.EPOCH, LocalRole.VIEWER, List.of("team"));
    private final LocalUser admin = new LocalUser("admin", "admin@example.com", "Admin", "salt", "hash", "version", true, false, Instant.EPOCH);
    private final IdentityService identity = new IdentityService(repository, legacy, new IdentityConfiguration(true, Duration.ofHours(8)),
        new CookiesConfiguration(true), Clock.fixed(Instant.EPOCH, ZoneOffset.UTC), Optional.of(audit));

    @BeforeEach
    void setUp() {
        when(repository.findById(user.id())).thenReturn(Optional.of(user));
    }

    @ParameterizedTest
    @ValueSource(strings = {"duplicate", "invalid-password", "invalid-email", "unauthorized"})
    void failedCreatesNeverEmitAnAccountChange(String mode) {
        assertThatThrownBy(() -> identity.createUser(mode.equals("unauthorized") ? user : admin,
            mode.equals("invalid-email") ? "invalid" : "new@example.com", "New", mode.equals("invalid-password") ? "bad" : PASSWORD,
            LocalRole.EDITOR, List.of("team"))).isInstanceOf(RuntimeException.class);
        verifyNoInteractions(audit);
    }

    @ParameterizedTest
    @ValueSource(strings = {"conflict", "invalid-password", "unknown", "unauthorized", "invalid-namespace"})
    void failedUpdatesNeverEmitAnAccountChange(String mode) {
        assertThatThrownBy(() -> identity.updateUser(mode.equals("unauthorized") ? user : admin, mode.equals("unknown") ? "missing" : user.id(),
            "Updated", false, mode.equals("invalid-password") ? "bad" : null, LocalRole.EDITOR,
            List.of(mode.equals("invalid-namespace") ? "BAD SPACE" : "team"))).isInstanceOf(RuntimeException.class);
        verifyNoInteractions(audit);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void successfulUpdatesRecordBeforeAndAfterAndWhetherThePasswordChanged(boolean resetPassword) {
        when(repository.update(any(), eq(user.authVersion()))).thenReturn(true);
        LocalUser updated = identity.updateUser(admin, user.id(), "Updated", true, resetPassword ? PASSWORD : null, LocalRole.EDITOR, List.of("changed"));
        verify(audit).account(AuditEvent.Action.UPDATE, admin, user, updated, resetPassword);
    }

    @Test
    void successfulCreationRecordsTheStoredAccountAfterTheWrite() {
        when(repository.create(any())).thenReturn(true);
        LocalUser created = identity.createUser(admin, "new@example.com", "New", PASSWORD, LocalRole.EDITOR, List.of("team"));
        var order = inOrder(repository, audit);
        order.verify(repository).create(created);
        order.verify(audit).account(AuditEvent.Action.CREATE, admin, null, created, true);
    }

    @ParameterizedTest
    @ValueSource(strings = {"incorrect-current", "invalid-new", "conflict"})
    void failedSelfPasswordChangesNeverEmitASuccess(String mode) {
        assertThatThrownBy(() -> identity.changePassword(user, mode.equals("incorrect-current") ? "wrong" : PASSWORD,
            mode.equals("invalid-new") ? "invalid" : "NewPassword1")).isInstanceOf(RuntimeException.class);
        verifyNoInteractions(audit);
    }

    @Test
    void initializationRecordsCreationOnceAndDoesNotRecordAConflictingSetup() {
        when(repository.create(any())).thenReturn(true);
        LocalUser owner = identity.initialize("owner@example.com", PASSWORD);
        verify(audit).account(AuditEvent.Action.CREATE, owner, null, owner, true);
        assertThatThrownBy(() -> identity.initialize("second@example.com", PASSWORD)).isInstanceOf(RuntimeException.class);
        verifyNoMoreInteractions(audit);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void onlyTheNodeThatImportsLegacyCredentialsRecordsTheirCreation(boolean createdHere) {
        when(legacy.credentials()).thenReturn(BasicAuthService.SaltedBasicAuthCredentials.salt(null, "owner@example.com", PASSWORD));
        when(repository.findById(IdentityService.OWNER_ID)).thenReturn(Optional.empty(), Optional.of(admin));
        when(repository.create(any())).thenReturn(createdHere);
        identity.isInitialized();
        identity.isInitialized();
        if (createdHere) verify(audit).account(eq(AuditEvent.Action.CREATE), isNull(), isNull(), any(LocalUser.class), eq(false));
        else verifyNoInteractions(audit);
        verify(repository, times(1)).create(any());
    }

    @ParameterizedTest
    @ValueSource(strings = {"cookie", "bearer", "invalid-bearer", "invalid-scheme", "expired"})
    void logoutAttributionHonorsExplicitCredentialsAndCapturesBeforeRevocation(String mode) {
        String cookieToken = "c".repeat(43);
        String bearerToken = "b".repeat(43);
        var headers = HttpRequest.GET("/");
        if (mode.equals("bearer") || mode.equals("invalid-bearer")) headers.bearerAuth(bearerToken);
        if (mode.equals("invalid-scheme")) headers.header("Authorization", "Unknown secret");
        HttpRequest<?> request = mock(HttpRequest.class);
        Cookies cookies = mock(Cookies.class);
        when(request.getCookies()).thenReturn(cookies);
        when(request.getHeaders()).thenReturn(headers.getHeaders());
        when(cookies.findCookie(IdentityService.SESSION_COOKIE)).thenReturn(Optional.of(Cookie.of(IdentityService.SESSION_COOKIE, cookieToken)));
        if (!mode.equals("expired")) when(repository.findSessionUser(Hashing.sha256Hex(cookieToken), Instant.EPOCH)).thenReturn(Optional.of(user));
        if (mode.equals("bearer")) when(repository.findSessionUser(Hashing.sha256Hex(bearerToken), Instant.EPOCH)).thenReturn(Optional.of(user));
        identity.signOut(request, HttpResponse.noContent());
        if (mode.equals("cookie") || mode.equals("bearer")) {
            var order = inOrder(repository, request);
            order.verify(repository).findSessionUser(Hashing.sha256Hex(mode.equals("bearer") ? bearerToken : cookieToken), Instant.EPOCH);
            order.verify(request).setAttribute(IdentityService.USER_ATTRIBUTE, user);
            order.verify(repository).deleteSession(Hashing.sha256Hex(cookieToken));
        } else {
            verify(request, never()).setAttribute(eq(IdentityService.USER_ATTRIBUTE), any());
        }
    }
}
