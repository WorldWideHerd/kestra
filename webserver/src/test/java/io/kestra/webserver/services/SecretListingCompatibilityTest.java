package io.kestra.webserver.services;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import io.kestra.core.identity.LocalUser;
import io.kestra.core.secret.SecretService;
import io.kestra.webserver.services.identity.IdentityAuthorizationService;
import io.micronaut.data.model.Pageable;
import io.micronaut.http.exceptions.HttpStatusException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

class SecretListingCompatibilityTest {
    @ParameterizedTest @ValueSource(strings = {"list", "inherited", "keys"})
    void shouldKeepLegacyEnvironmentMetadataRestrictedToAdmins(String method) {
        var policy = mock(IdentityAuthorizationService.class);
        var environment = mock(SecretService.class);
        var listing = new SecretListingService<String>(environment, Optional.empty(), Optional.of(policy));
        assertThatThrownBy(() -> {
            if (method.equals("list")) listing.list(Pageable.from(1, 25), "main", List.of());
            else if (method.equals("inherited")) listing.listInheritedSecretKeys("main", "company");
            else listing.listSecretKeys("main", "company");
        }).isInstanceOf(HttpStatusException.class);
        verifyNoInteractions(environment);
    }

    @Test
    void shouldPreserveLegacyBasicAuthenticationAndAdministratorListings() throws Exception {
        var policy = mock(IdentityAuthorizationService.class);
        var user = mock(LocalUser.class);
        when(policy.currentUser()).thenReturn(Optional.of(user));
        when(policy.isAdmin(user)).thenReturn(true);
        var environment = mock(SecretService.class);
        when(environment.environmentSecretKeys()).thenReturn(Set.of("ENV_TOKEN"));
        var listing = new SecretListingService<String>(environment, Optional.empty(), Optional.of(policy));
        assertThat(listing.list(Pageable.from(1, 25), "main", List.of())).containsExactly("ENV_TOKEN");
        assertThat(new SecretListingService<String>(environment).listInheritedSecretKeys("main", "company")).containsKey("company");
    }

    @Test
    void shouldUseScopedManagedMetadataWithoutReadingEnvironmentKeys() throws Exception {
        var managed = mock(ManagedSecretService.class);
        var environment = mock(SecretService.class);
        when(managed.inherited("main", "company")).thenReturn(java.util.Map.of("company", Set.of("MANAGED")));
        var listing = new SecretListingService<String>(environment, Optional.of(managed), Optional.empty());
        assertThat(listing.listInheritedSecretKeys("main", "company")).containsEntry("company", Set.of("MANAGED"));
        verifyNoInteractions(environment);
    }
}
