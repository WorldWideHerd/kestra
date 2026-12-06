package io.kestra.webserver.services.identity;

import java.time.*;
import java.util.*;
import java.util.stream.Stream;

import io.kestra.core.audit.AuditService;
import io.kestra.core.exceptions.ValidationErrorException;
import io.kestra.core.identity.*;
import io.kestra.core.models.AccessScope;
import io.kestra.core.utils.Hashing;
import io.micronaut.core.propagation.PropagatedContext;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.exceptions.HttpStatusException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.*;
import org.mockito.ArgumentCaptor;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

class ServiceAccountServiceTest {
    private final Instant now = Instant.parse("2026-12-06T10:00:00Z");
    private final ServiceAccountRepository repository = mock(ServiceAccountRepository.class);
    private final AuditService audit = mock(AuditService.class);
    private final ServiceAccountService service = new ServiceAccountService(repository, Optional.of(audit), Clock.fixed(now, ZoneOffset.UTC));
    private final LocalUser administrator = new LocalUser("admin", "admin@test.example", "Admin", "salt", "hash", "v", false, false, now, LocalRole.ADMIN, List.of("*"));
    private final LocalServiceAccount account = new LocalServiceAccount("sa_ci", "CI", null, LocalRole.EDITOR, List.of("company"), false, "v1", now, now);

    @BeforeEach void setUp() {
        when(repository.find(account.id())).thenReturn(Optional.of(account));
        when(repository.issue(any(), any(), any())).thenReturn(true);
    }

    @Test void shouldGenerateIndependentHighEntropyCredentialsAndPersistOnlyHashes() {
        var first = issue(Set.of(ApiTokenScope.READ), List.of("company.team"), now.plusSeconds(60));
        var second = issue(Set.of(ApiTokenScope.READ, ApiTokenScope.WRITE), List.of("company"), now.plus(Duration.ofDays(365)));
        assertThat(first.value()).matches("kestra_sa_[A-Za-z0-9_-]{43}").isNotEqualTo(second.value());
        assertThat(first.metadata().tokenHash()).isEqualTo(Hashing.sha256Hex(first.value()));
        assertThat(first.toString()).doesNotContain(first.value(), first.metadata().tokenHash());
        assertThat(first.metadata().toString()).doesNotContain(first.value(), first.metadata().tokenHash());
        verify(repository).issue(first.metadata(), null, now);
        verify(repository).issue(second.metadata(), null, now);
    }

    @ParameterizedTest @ValueSource(longs = {-1, 0, 1, 59, 31_536_001, Long.MAX_VALUE})
    void shouldRejectTokensOutsideTheAllowedExpiryWindow(long seconds) {
        Instant expires = seconds == Long.MAX_VALUE ? Instant.MAX : now.plusSeconds(seconds);
        assertThatThrownBy(() -> issue(Set.of(ApiTokenScope.READ), List.of("company"), expires)).isInstanceOf(ValidationErrorException.class);
        verify(repository, never()).issue(any(), any(), any());
        verifyNoInteractions(audit);
    }

    static Stream<Arguments> invalidScopes() {
        return Stream.of(Arguments.of((Object) null), Arguments.of(Set.of()), Arguments.of(Set.of(ApiTokenScope.WRITE)),
            Arguments.of(new HashSet<>(Arrays.asList(ApiTokenScope.READ, null))));
    }

    @ParameterizedTest @MethodSource("invalidScopes")
    void shouldRejectMissingUnknownOrWriteOnlyScopes(Set<ApiTokenScope> scopes) {
        assertThatThrownBy(() -> issue(scopes, List.of("company"), now.plusSeconds(3600))).isInstanceOf(ValidationErrorException.class);
        verify(repository, never()).issue(any(), any(), any());
    }

    @ParameterizedTest @ValueSource(strings = {"*", "other", "company2", "company._internal..bad", "company/../other", "Company", "company\n"})
    void shouldRejectInvalidOrWiderTokenNamespaces(String namespace) {
        assertThatThrownBy(() -> issue(Set.of(ApiTokenScope.READ), List.of(namespace), now.plusSeconds(3600))).isInstanceOf(ValidationErrorException.class);
        verify(repository, never()).issue(any(), any(), any());
    }

    @ParameterizedTest @ValueSource(strings = {"company", "company._internal", "company.-ops", "company._internal.-ops"})
    void shouldPreserveTheCoreNamespaceContractForTokenScopes(String namespace) {
        assertThat(issue(Set.of(ApiTokenScope.READ), List.of(namespace, namespace), now.plusSeconds(3600)).metadata().namespaces()).containsExactly(namespace);
    }

    @ParameterizedTest @NullAndEmptySource @ValueSource(strings = {" ", "\n", "\t"})
    void shouldRejectEmptyAccountAndTokenNames(String name) {
        assertThatThrownBy(() -> service.create(administrator, name, null, LocalRole.VIEWER, List.of())).isInstanceOf(ValidationErrorException.class);
        assertThatThrownBy(() -> service.issue(administrator, account.id(), name, Set.of(ApiTokenScope.READ), List.of("company"), now.plusSeconds(3600), null))
            .isInstanceOf(ValidationErrorException.class);
    }

    @ParameterizedTest @ValueSource(strings = {"admin-role", "long-name", "long-description", "too-many-grants", "long-grant"})
    void shouldValidateAccountPermissionAndMetadataBoundaries(String invalid) {
        assertThatThrownBy(() -> service.create(administrator, invalid.equals("long-name") ? "a".repeat(257) : "CI",
            invalid.equals("long-description") ? "x".repeat(2049) : null, invalid.equals("admin-role") ? LocalRole.ADMIN : LocalRole.EDITOR,
            invalid.equals("too-many-grants") ? Collections.nCopies(101, "company") : List.of(invalid.equals("long-grant") ? "a".repeat(151) : "company")))
            .isInstanceOf(ValidationErrorException.class);
        verify(repository, never()).create(any());
    }

    @Test void shouldRejectWriteScopeOnViewerAccounts() {
        when(repository.find(account.id())).thenReturn(Optional.of(new LocalServiceAccount(account.id(), "CI", null, LocalRole.VIEWER, List.of("company"), false, "v1", now, now)));
        assertThatThrownBy(() -> issue(Set.of(ApiTokenScope.READ, ApiTokenScope.WRITE), List.of("company"), now.plusSeconds(3600)))
            .isInstanceOf(ValidationErrorException.class);
    }

    @ParameterizedTest @ValueSource(strings = {"issue", "rotate", "update", "delete"})
    void shouldReportConcurrentChangesWithoutAuditingSuccess(String operation) {
        when(repository.issue(any(), any(), any())).thenReturn(false);
        assertThatThrownBy(() -> {
            switch (operation) {
                case "issue", "rotate" -> service.issue(administrator, account.id(), "CI", Set.of(ApiTokenScope.READ), List.of("company"), now.plusSeconds(3600), operation.equals("rotate") ? "old" : null);
                case "update" -> service.update(administrator, account.id(), "old", "CI", null, false, LocalRole.EDITOR, List.of("company"));
                default -> service.delete(administrator, account.id(), "old");
            }
        }).isInstanceOfSatisfying(HttpStatusException.class, failure -> assertThat(failure.getStatus().getCode()).isEqualTo(409));
        verifyNoInteractions(audit);
    }

    @ParameterizedTest @ValueSource(strings = {"", "kestra_sa_", "kestra_sa_bad", "Bearer bad", "kestra_sa_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!", "kestra_sa_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"})
    void shouldRejectMalformedCredentialsWithoutQueryingStorage(String token) {
        assertThat(service.authenticate(HttpRequest.GET("/"), token)).isEmpty();
        verify(repository, never()).authenticate(any(), any());
    }

    @Test void shouldAttachOnlyTheNonSecretCredentialIdAndEffectivePermissions() {
        var issued = issue(Set.of(ApiTokenScope.READ), List.of("company.team"), now.plusSeconds(3600));
        when(repository.authenticate(issued.metadata().tokenHash(), now)).thenReturn(Optional.of(new ServiceAccountCredentials(account, issued.metadata())));
        var request = HttpRequest.GET("/");
        assertThat(service.authenticate(request, issued.value()).orElseThrow().namespaces()).containsExactly("company.team");
        assertThat(request.getAttribute(ServiceAccountService.TOKEN_ATTRIBUTE, String.class)).contains(issued.metadata().id());
    }

    @Test void shouldRevalidateTokenAuthorityInPropagatedAndBackgroundContexts() {
        var issued = issue(Set.of(ApiTokenScope.READ), List.of("company.team"), now.plusSeconds(3600));
        var policy = new IdentityAuthorizationService(mock(IdentityRepository.class), Optional.of(repository));
        when(repository.credentials(eq(account.id()), eq(issued.metadata().id()), any())).thenReturn(Optional.of(new ServiceAccountCredentials(account, issued.metadata())), Optional.empty());
        try (var ignored = PropagatedContext.getOrEmpty().plus(new IdentityContext(account.id(), issued.metadata().id())).propagate()) {
            assertThat(policy.currentScope().namespaces()).containsExactly("company.team");
            assertThat(policy.currentScope().kind()).isEqualTo(AccessScope.Kind.DENY_ALL);
        }
        assertThat(policy.user(account.id())).isEmpty();
    }

    private ServiceAccountService.IssuedToken issue(Set<ApiTokenScope> scopes, List<String> grants, Instant expires) {
        return service.issue(administrator, account.id(), "CI token", scopes, grants, expires, null);
    }
}
