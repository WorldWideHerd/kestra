package io.kestra.core.identity;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.EnumSource;

import static org.assertj.core.api.Assertions.*;

class ServiceAccountCredentialsTest {
    static Stream<Arguments> grants() {
        return Stream.of(
            Arguments.of(List.of("company"), List.of("company.team"), List.of("company.team")),
            Arguments.of(List.of("company.team"), List.of("company"), List.of("company.team")),
            Arguments.of(List.of("*"), List.of("company._internal"), List.of("company._internal")),
            Arguments.of(List.of("company.-ops"), List.of("*"), List.of("company.-ops")),
            Arguments.of(List.of("*"), List.of("*"), List.of("*")),
            Arguments.of(List.of("company.team"), List.of("company.team2"), List.of()),
            Arguments.of(List.of("company.team2"), List.of("company.team"), List.of()),
            Arguments.of(List.of("Company"), List.of("company"), List.of()),
            Arguments.of(List.of("company.a", "company.b"), List.of("company.a"), List.of("company.a")),
            Arguments.of(List.of("company.a"), List.of("company.a", "other"), List.of("company.a")),
            Arguments.of(List.of(), List.of("*"), List.of()),
            Arguments.of(List.of("*"), List.of(), List.of()));
    }

    @ParameterizedTest @MethodSource("grants")
    void shouldIntersectTokenAndAccountGrantsWithoutWideningSubtrees(List<String> account, List<String> token, List<String> expected) {
        var credentials = credentials(LocalRole.EDITOR, Set.of(ApiTokenScope.READ, ApiTokenScope.WRITE), account, token);
        assertThat(credentials.principal().namespaces()).isEqualTo(expected);
        assertThat(credentials.principal().owner()).isFalse();
        assertThat(credentials.principal().passwordHash()).isNull();
    }

    @ParameterizedTest @EnumSource(value = LocalRole.class, names = {"EDITOR", "VIEWER"})
    void shouldCapWriteScopeAtTheAccountRole(LocalRole role) {
        assertThat(credentials(role, Set.of(ApiTokenScope.READ), List.of("*"), List.of("*")).principal().role()).isEqualTo(LocalRole.VIEWER);
        assertThat(credentials(role, Set.of(ApiTokenScope.READ, ApiTokenScope.WRITE), List.of("*"), List.of("*")).principal().role()).isEqualTo(role);
    }

    private static ServiceAccountCredentials credentials(LocalRole role, Set<ApiTokenScope> scopes, List<String> grants, List<String> tokenGrants) {
        var account = new LocalServiceAccount("sa_test", "CI", null, role, grants, false, "v1", Instant.EPOCH, Instant.EPOCH);
        var token = new ServiceAccountToken("t", account.id(), "CI token", "hash", "v1", scopes, tokenGrants, Instant.EPOCH, Instant.MAX, null);
        return new ServiceAccountCredentials(account, token);
    }
}
