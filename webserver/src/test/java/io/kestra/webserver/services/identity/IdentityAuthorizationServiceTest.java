package io.kestra.webserver.services.identity;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import io.kestra.core.exceptions.ValidationErrorException;
import io.kestra.core.identity.IdentityRepository;
import io.kestra.core.identity.LocalRole;
import io.kestra.core.identity.LocalUser;
import io.kestra.core.models.AccessScope;

import io.micronaut.core.propagation.PropagatedContext;
import io.micronaut.http.exceptions.HttpStatusException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class IdentityAuthorizationServiceTest {
    private final IdentityRepository repository = mock(IdentityRepository.class);
    private final IdentityAuthorizationService policy = new IdentityAuthorizationService(repository);

    @ParameterizedTest(name = "{0}, write={1}, namespace={2}, granted={3}")
    @MethodSource("permissions")
    void shouldEnforceRoleAndNamespaceBoundaries(LocalRole role, boolean write, String namespace, boolean expected) {
        LocalUser user = user(role, List.of("company.team"), false);
        assertThat(policy.allows(user, write, namespace)).isEqualTo(expected);
        if (expected) {
            policy.require(user, write, namespace);
        } else {
            assertThatThrownBy(() -> policy.require(user, write, namespace)).isInstanceOfSatisfying(HttpStatusException.class,
                error -> assertThat(error.getStatus().getCode()).isEqualTo(403));
        }
    }

    static Stream<Arguments> permissions() {
        return Stream.of(LocalRole.values()).flatMap(role -> Stream.of(false, true).flatMap(write ->
            Stream.of("company.team", "company.team.child", "company.team.child.deep", "company", "company.team2", "company.team_evil", "Company.team", "other", "", "company.team%2eother")
                .map(namespace -> Arguments.of(role, write, namespace, role == LocalRole.ADMIN ||
                    (!write || role == LocalRole.EDITOR) && (namespace.equals("company.team") || namespace.startsWith("company.team."))))));
    }

    @ParameterizedTest
    @EnumSource(LocalRole.class)
    void shouldDenyDisabledAccountsEvenWhenTheyHaveGlobalGrants(LocalRole role) {
        LocalUser disabled = user(role, List.of("*"), true);
        assertThat(policy.allows(disabled, false, "anything")).isFalse();
        assertThat(policy.allows(disabled, true, "anything")).isFalse();
        assertThat(policy.isAdmin(disabled)).isFalse();
    }

    @ParameterizedTest
    @EnumSource(LocalRole.class)
    void shouldInterpretGlobalGrantsWithoutGrantingAdministration(LocalRole role) {
        LocalUser user = user(role, List.of("*"), false);
        assertThat(policy.allows(user, false, "other.namespace")).isTrue();
        assertThat(policy.allows(user, true, "other.namespace")).isEqualTo(role != LocalRole.VIEWER);
        assertThat(policy.isAdmin(user)).isEqualTo(role == LocalRole.ADMIN);
    }

    @ParameterizedTest
    @EnumSource(value = LocalRole.class, names = {"EDITOR", "VIEWER"})
    void shouldGrantNothingToAnAccountWithoutNamespaces(LocalRole role) {
        assertThat(policy.scope(user(role, List.of(), false), false)).isEqualTo(AccessScope.denyAll());
        assertThat(policy.allows(user(role, List.of(), false), false, null)).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "Company", "company.", ".company", "company..team", "company.*", "company/%", "company/team", "company\\team", "company%2eteam", "company,other", "a\nb", "*.*", "%", "_root", "-root", "équipe"})
    void shouldRejectMalformedNamespaceGrants(String namespace) {
        assertThatThrownBy(() -> IdentityAuthorizationService.validateNamespaces(LocalRole.EDITOR, List.of(namespace)))
            .isInstanceOf(ValidationErrorException.class);
    }

    @Test
    void shouldRejectExcessiveGrantsAndLongOrNullNamespaceIds() {
        assertThatThrownBy(() -> IdentityAuthorizationService.validateNamespaces(LocalRole.VIEWER, List.of("a".repeat(151))))
            .isInstanceOf(ValidationErrorException.class);
        assertThatThrownBy(() -> IdentityAuthorizationService.validateNamespaces(LocalRole.VIEWER, java.util.Collections.nCopies(101, "company")))
            .isInstanceOf(ValidationErrorException.class);
        assertThatThrownBy(() -> IdentityAuthorizationService.validateNamespaces(LocalRole.VIEWER, java.util.Arrays.asList("company", null)))
            .isInstanceOf(ValidationErrorException.class);
        assertThat(IdentityAuthorizationService.validateNamespaces(LocalRole.VIEWER, List.of("a".repeat(150)))).hasSize(1);
    }

    @Test
    void shouldCopyDeduplicateAndSortGrantsAndProtectTheOwner() {
        List<String> grants = new ArrayList<>(List.of("z.team", "a-team_2", "z.team"));
        List<String> validated = IdentityAuthorizationService.validateNamespaces(LocalRole.EDITOR, grants);
        grants.clear();
        assertThat(validated).containsExactly("a-team_2", "z.team");
        LocalUser owner = new LocalUser("owner", "owner@example.com", "Owner", "salt", "hash", "v", true, false, Instant.EPOCH, LocalRole.VIEWER, List.of());
        assertThat(owner.role()).isEqualTo(LocalRole.ADMIN);
        assertThat(owner.namespaces()).containsExactly("*");
        assertThatThrownBy(() -> owner.namespaces().clear()).isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void shouldDistinguishBackgroundWorkFromAMissingOrDisabledAuthenticatedCaller() {
        assertThat(policy.currentScope()).isEqualTo(AccessScope.global());
        try (var ignored = PropagatedContext.getOrEmpty().plus(new IdentityContext("u")).propagate()) {
            when(repository.findById("u")).thenReturn(Optional.empty());
            assertThat(policy.currentScope()).isEqualTo(AccessScope.denyAll());
            when(repository.findById("u")).thenReturn(Optional.of(user(LocalRole.EDITOR, List.of("company.team"), false)));
            assertThat(policy.currentScope()).isEqualTo(AccessScope.namespaces(List.of("company.team")));
            when(repository.findById("u")).thenReturn(Optional.of(user(LocalRole.ADMIN, List.of("*"), true)));
            assertThat(policy.currentScope()).isEqualTo(AccessScope.denyAll());
        }
        assertThat(policy.currentScope()).isEqualTo(AccessScope.global());
    }

    private static LocalUser user(LocalRole role, List<String> namespaces, boolean disabled) {
        return new LocalUser("u", "u@example.com", "User", "salt", "hash", "v", false, disabled, Instant.EPOCH, role, namespaces);
    }
}
