package io.kestra.core.secret;

import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

class ManagedSecretResolutionTest {
    private final ManagedSecretRepository repository = mock(ManagedSecretRepository.class);
    private final ManagedSecretCipher cipher = new ManagedSecretCipher(new ManagedSecretEncryptionConfiguration("test", Map.of("test", Base64.getEncoder().encodeToString(new byte[32]))));
    private final ManagedSecretConfiguration configuration = new ManagedSecretConfiguration(true);
    private final LocalManagedSecretResolver resolver = new LocalManagedSecretResolver(repository, cipher, configuration);

    @Test
    void shouldRejectAnEnabledStoreWithoutAResolverInsteadOfSilentlyUsingTheEnvironment() {
        assertThatIllegalStateException().isThrownBy(() -> new SecretService(Optional.empty(), Optional.of(configuration)));
    }

    @ParameterizedTest @ValueSource(strings = {"company.team.child", "company.team", "company"})
    void shouldFindTheNearestAvailableAncestorWithoutSearchingSiblings(String location) {
        when(repository.find("main", location, "TOKEN")).thenReturn(Optional.of(secret(location, location)));
        assertThat(resolver.find("main", "company.team.child", "token")).contains(location);
        var order = inOrder(repository);
        for (String candidate : configuration.namespaces("company.team.child")) {
            order.verify(repository).find("main", candidate, "TOKEN");
            if (candidate.equals(location)) break;
        }
        verifyNoMoreInteractions(repository);
    }

    @Test
    void shouldDisableInheritanceAndNeverCacheMissesOrValues() {
        var local = new LocalManagedSecretResolver(repository, cipher, new ManagedSecretConfiguration(false));
        when(repository.find("main", "company.team", "TOKEN")).thenReturn(Optional.empty(), Optional.of(secret("company.team", "new")), Optional.empty());
        assertThat(local.find("main", "company.team", "TOKEN")).isEmpty();
        assertThat(local.find("main", "company.team", "TOKEN")).contains("new");
        assertThat(local.find("main", "company.team", "TOKEN")).isEmpty();
        verify(repository, never()).find("main", "company", "TOKEN");
    }

    @Test
    void shouldNotFallBackToAnAncestorOnStorageOrDecryptionFailure() {
        when(repository.find("main", "company.team", "TOKEN")).thenThrow(new IllegalStateException("database credential"));
        assertThatThrownBy(() -> resolver.find("main", "company.team", "TOKEN")).isInstanceOf(SecretException.class).hasMessage("Managed secrets are unavailable.").hasNoCause();
        verify(repository, never()).find("main", "company", "TOKEN");
        reset(repository);
        when(repository.find("main", "company.team", "TOKEN")).thenReturn(Optional.of(new EncryptedSecret(secret("company.team", "value").metadata(), "missing", "invalid")));
        assertThatThrownBy(() -> resolver.find("main", "company.team", "TOKEN")).isInstanceOf(SecretException.class);
        verify(repository, never()).find("main", "company", "TOKEN");
    }

    @Test
    void shouldUseEnvironmentOnlyOnMissingManagedSecretAndTreatEmptyAsAnOverride() throws Exception {
        ManagedSecretResolver managed = mock(ManagedSecretResolver.class);
        var service = new SecretService(Optional.of(managed), Optional.of(configuration));
        var field = SecretService.class.getDeclaredField("decodedSecrets");
        field.setAccessible(true);
        field.set(service, Map.of("TOKEN", "environment"));
        when(managed.find("main", "company", "token")).thenReturn(Optional.empty(), Optional.of(""), Optional.of("managed"));
        assertThat(service.findSecret("main", "company", "token")).isEqualTo("environment");
        assertThat(service.findSecret("main", "company", "token")).isEmpty();
        assertThat(service.findSecretObject("main", "company", "token").value()).isEqualTo("managed");
        when(managed.find("main", "company", "token")).thenThrow(new SecretException("unavailable"));
        assertThatThrownBy(() -> service.findSecret("main", "company", "token")).isInstanceOf(SecretException.class).isNotInstanceOf(SecretNotFoundException.class);
        assertThatThrownBy(() -> service.findSecret("main", "company", "missing")).isInstanceOf(SecretNotFoundException.class);
    }

    @ParameterizedTest @ValueSource(strings = {"company.other", "company.team.child", "company2", "other", "company.team2"})
    void shouldRejectExplicitSiblingDescendantAndUnrelatedNamespaces(String namespace) {
        var service = new SecretService(Optional.of(resolver), Optional.of(configuration));
        assertThatThrownBy(() -> service.checkNamespaceAccess("company.team", namespace)).isInstanceOf(SecretException.class);
    }

    @Test
    void shouldAllowOnlyConfiguredAncestorsAndPreserveLegacyNamespaceChecks() {
        var service = new SecretService(Optional.of(resolver), Optional.of(configuration));
        service.checkNamespaceAccess("company.team", "company.team");
        service.checkNamespaceAccess("company.team", "company");
        assertThatThrownBy(() -> new SecretService(Optional.of(resolver), Optional.of(new ManagedSecretConfiguration(false))).checkNamespaceAccess("company.team", "company"))
            .isInstanceOf(SecretException.class);
        new SecretService().checkNamespaceAccess("company.team", "unrelated");
        assertThat(configuration.namespaces("company.team.child")).containsExactly("company.team.child", "company.team", "company");
    }

    @ParameterizedTest @NullAndEmptySource @ValueSource(strings = {"UPPER", "a..b", ".a", "a.", "../escape", "a/b", "a b", "a%", "a\u0000b"})
    void shouldRejectInvalidNamespacesBeforeRepositoryAccess(String namespace) {
        assertThatIllegalArgumentException().isThrownBy(() -> resolver.find("main", namespace, "TOKEN"));
        verifyNoInteractions(repository);
    }

    @ParameterizedTest @NullAndEmptySource @ValueSource(strings = {"a b", "../a/b", "with%", "with\nnewline", "é", "a\u0000b"})
    void shouldRejectInvalidKeys(String key) {
        assertThatIllegalArgumentException().isThrownBy(() -> SecretIdentifiers.key(key));
    }

    @Test
    void shouldUseUnambiguousTenantAndNamespaceIdentitiesAndLocaleIndependentKeys() {
        var previous = Locale.getDefault();
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"));
            assertThat(SecretIdentifiers.key("api.token-1")).isEqualTo("API.TOKEN-1");
        } finally { Locale.setDefault(previous); }
        assertThat(SecretIdentifiers.id("main", "company", "token")).isEqualTo(SecretIdentifiers.id("main", "company", "TOKEN"));
        assertThat(List.of(SecretIdentifiers.id(null, "company", "TOKEN"), SecretIdentifiers.id("main", "company", "TOKEN"),
            SecretIdentifiers.id("other", "company", "TOKEN"), SecretIdentifiers.id("main", "company.child", "TOKEN"))).doesNotHaveDuplicates();
        assertThatIllegalArgumentException().isThrownBy(() -> SecretIdentifiers.key("x".repeat(257)));
        assertThatIllegalArgumentException().isThrownBy(() -> SecretIdentifiers.validate("main", "x".repeat(151)));
        assertThat(SecretIdentifiers.key("x".repeat(256))).hasSize(256);
    }

    private EncryptedSecret secret(String namespace, String value) {
        return cipher.encrypt(new SecretMetadata("main", namespace, "TOKEN", null, "version", Instant.EPOCH, Instant.EPOCH), value);
    }
}
