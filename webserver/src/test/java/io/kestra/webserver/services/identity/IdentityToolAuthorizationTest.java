package io.kestra.webserver.services.identity;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import io.kestra.core.ai.agent.models.AgentPrincipal;
import io.kestra.core.events.Actor;
import io.kestra.core.identity.IdentityRepository;
import io.kestra.core.identity.LocalRole;
import io.kestra.core.identity.LocalUser;
import io.kestra.core.models.AccessScope;
import io.kestra.core.tenant.TenantService;
import io.kestra.webserver.services.ai.agent.AgentCallContext;
import io.kestra.webserver.services.ai.agent.tool.ToolCatalog;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class IdentityToolAuthorizationTest {
    private final IdentityRepository repository = mock(IdentityRepository.class);
    private final IdentityAuthorizationService authorization = new IdentityAuthorizationService(repository);
    private final IdentityMcpFlowAccessControl flows = new IdentityMcpFlowAccessControl(authorization);
    private final IdentityAgentToolPermissionEvaluator tools = new IdentityAgentToolPermissionEvaluator(authorization);

    @ParameterizedTest
    @EnumSource(LocalRole.class)
    void shouldApplyTheExecutionRoleWhenListingOrCallingMcpFlows(LocalRole role) {
        when(repository.findById("u")).thenReturn(Optional.of(user(role, false)));
        assertThat(flows.executableScope("u", "main", "server")).isEqualTo(switch (role) {
            case ADMIN -> AccessScope.global();
            case EDITOR -> AccessScope.namespaces(List.of("company.team"));
            case VIEWER -> AccessScope.denyAll();
        });
    }

    @Test
    void shouldRecheckMcpPermissionsAfterCachedToolDiscoveryAndEveryAccountChange() {
        when(repository.findById("u")).thenReturn(Optional.of(user(LocalRole.EDITOR, false)));
        assertThat(flows.executableScope("u", "main", "server").kind()).isEqualTo(AccessScope.Kind.NAMESPACES);
        when(repository.findById("u")).thenReturn(Optional.of(user(LocalRole.VIEWER, false)));
        assertThat(flows.executableScope("u", "main", "server")).isEqualTo(AccessScope.denyAll());
        when(repository.findById("u")).thenReturn(Optional.of(user(LocalRole.ADMIN, true)));
        assertThat(flows.executableScope("u", "main", "server")).isEqualTo(AccessScope.denyAll());
        when(repository.findById("u")).thenReturn(Optional.empty());
        assertThat(flows.executableScope("u", "main", "server")).isEqualTo(AccessScope.denyAll());
        assertThat(flows.executableScope(null, "main", "server")).isEqualTo(AccessScope.denyAll());
    }

    @ParameterizedTest
    @EnumSource(LocalRole.class)
    void shouldReserveUnscopedPlatformToolsForAdministrators(LocalRole role) {
        when(repository.findById("u")).thenReturn(Optional.of(user(role, false)));
        var platform = mock(ToolCatalog.ToolEntry.class);
        var draft = mock(ToolCatalog.ToolEntry.class);
        when(draft.isAuthoring()).thenReturn(true);
        AgentPrincipal principal = principal("u");
        assertThat(tools.isAllowed(platform, "main", principal)).isEqualTo(role == LocalRole.ADMIN);
        assertThat(tools.isAllowed(draft, "main", principal)).isEqualTo(role == LocalRole.ADMIN);
        assertThat(tools.isAllowed(platform, "main", null)).isFalse();
        when(repository.findById("u")).thenReturn(Optional.of(user(role, true)));
        assertThat(tools.isAllowed(platform, "main", principal)).isFalse();
        assertThat(tools.isAllowed(draft, "main", principal)).isFalse();
    }

    @Test
    void shouldResolveOnlyLiveAccountsInExistingTenants() {
        TenantService tenants = mock(TenantService.class);
        when(tenants.listTenants()).thenReturn(List.of("main"));
        when(repository.findById("u")).thenReturn(Optional.of(user(LocalRole.EDITOR, false)));
        var resolver = new IdentityAgentPrincipalResolver(authorization, tenants);
        assertThat(resolver.resolve("u", "main").userId()).isEqualTo("u");
        assertThat(resolver.resolve("u", "another")).isNull();
        assertThat(resolver.resolve(null, "main")).isNull();
        assertThat(resolver.reachableTenants("u")).containsExactly("main");
        when(repository.findById("u")).thenReturn(Optional.empty());
        assertThat(resolver.reachableTenants("u")).isEmpty();
        assertThat(resolver.resolve("u", "main")).isNull();
    }

    @Test
    void shouldCarryAndRestoreAnAgentsCallerAcrossToolCallsIncludingFailures() {
        when(repository.findById("u")).thenReturn(Optional.of(user(LocalRole.EDITOR, false)));
        var scope = new IdentityAgentToolCallScope();
        var context = AgentCallContext.Context.builder().tenant("main").principal(principal("u")).build();
        assertThat(authorization.currentUser()).isEmpty();
        assertThat(scope.call(context, () -> authorization.currentUser().orElseThrow().id())).isEqualTo("u");
        assertThat(authorization.currentUser()).isEmpty();
        assertThatThrownBy(() -> scope.call(context, () -> {throw new IllegalStateException("Tool failure");})).isInstanceOf(IllegalStateException.class);
        assertThat(authorization.currentUser()).isEmpty();
        assertThat(scope.call(AgentCallContext.Context.ofTenant("main"), authorization::currentScope)).isEqualTo(AccessScope.denyAll());
    }

    @Test
    void shouldUseTheToolsPrincipalInsteadOfAnOuterRequestsIdentity() {
        LocalUser other = new LocalUser("outer", "outer@example.com", "Outer", "salt", "hash", "v", false, false, Instant.EPOCH, LocalRole.ADMIN, List.of("*"));
        when(repository.findById("outer")).thenReturn(Optional.of(other));
        when(repository.findById("u")).thenReturn(Optional.of(user(LocalRole.VIEWER, false)));
        var scope = new IdentityAgentToolCallScope();
        var context = AgentCallContext.Context.builder().tenant("main").principal(principal("u")).build();
        try (var ignored = io.micronaut.core.propagation.PropagatedContext.getOrEmpty().plus(new IdentityContext("outer")).propagate()) {
            assertThat(scope.call(context, () -> authorization.currentUser().orElseThrow().id())).isEqualTo("u");
            var actors = new IdentityActorResolver(mock(IdentityService.class));
            assertThat(scope.call(context, () -> actors.resolve().userId())).isEqualTo("u");
            assertThat(authorization.currentUser()).contains(other);
            assertThat(actors.resolve()).isNull();
        }
    }

    @Test
    void shouldPropagateTheCapturedActorToMcpPlatformToolsAndRestoreItAfterTheCall() {
        Actor actor = new Actor("u", "127.0.0.1", null);
        var context = AgentCallContext.Context.builder().tenant("main").principal(principal("u")).actor(actor).build();
        var actors = new IdentityActorResolver(mock(IdentityService.class));
        assertThat(new IdentityAgentToolCallScope().call(context, actors::resolve)).isEqualTo(actor);
        assertThat(actors.resolve()).isNull();
    }

    private static AgentPrincipal principal(String id) {
        return new AgentPrincipal() {
            @Override
            public String userId() {
                return id;
            }
        };
    }

    private static LocalUser user(LocalRole role, boolean disabled) {
        return new LocalUser("u", "u@example.com", "User", "salt", "hash", "v", false, disabled, Instant.EPOCH, role, List.of("company.team"));
    }
}
