package io.kestra.core.secret;

import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import io.kestra.core.models.namespaces.NamespaceInterface;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

class ManagedSecretNamespaceCompatibilityTest {
    private final ManagedSecretRepository repository = mock(ManagedSecretRepository.class);
    private final ManagedSecretCipher cipher = new ManagedSecretCipher(new ManagedSecretEncryptionConfiguration("test",
        Map.of("test", Base64.getEncoder().encodeToString(new byte[32]))));
    private final ManagedSecretConfiguration configuration = new ManagedSecretConfiguration(true);
    private final LocalManagedSecretResolver resolver = new LocalManagedSecretResolver(repository, cipher, configuration);

    static Stream<String> validNamespaces() {
        return Stream.of("company._internal", "company.-ops", "company._", "company.-", "company.__", "company.--", "company._internal.-ops",
            "company.-ops._internal", "0._0.-1", "a_b.c-d", "a".repeat(150), "a." + "_".repeat(148));
    }

    @ParameterizedTest @MethodSource("validNamespaces")
    void shouldAcceptEveryCoreNamespaceShapeAndEncryptValuesBoundToIt(String namespace) {
        assertThat(Pattern.matches(NamespaceInterface.ID_PATTERN, namespace)).isTrue();
        SecretIdentifiers.validate("main", namespace);
        var stored = encrypted(namespace, "private");
        assertThat(cipher.decrypt("main", namespace, "TOKEN", stored)).isEqualTo("private");
        assertThat(SecretIdentifiers.id("main", namespace, "token")).isEqualTo(SecretIdentifiers.id("main", namespace, "TOKEN"));
    }

    @ParameterizedTest @MethodSource("validNamespaces")
    void shouldResolveManagedValuesAndEnvironmentFallbackInValidNamespaces(String namespace) throws Exception {
        var service = service(resolver, configuration);
        assertThat(service.findSecret("main", namespace, "TOKEN")).isEqualTo("environment");
        when(repository.find("main", namespace, "TOKEN")).thenReturn(Optional.of(encrypted(namespace, "managed")));
        assertThat(service.findSecret("main", namespace, "TOKEN")).isEqualTo("managed");
        assertThat(service.findSecretObject("main", namespace, "TOKEN").value()).isEqualTo("managed");
        when(repository.find("main", namespace, "TOKEN")).thenReturn(Optional.of(encrypted(namespace, "")));
        assertThat(service.findSecret("main", namespace, "TOKEN")).isEmpty();
    }

    @ParameterizedTest @ValueSource(strings = {"_internal", "-ops", "_", "-", "_internal.-ops", "-ops._internal"})
    void shouldInheritWithoutAllowingSiblingOrDescendantNamespaceBypasses(String suffix) throws Exception {
        String namespace = "company." + suffix;
        var parent = namespace.substring(0, namespace.lastIndexOf('.'));
        when(repository.find("main", parent, "TOKEN")).thenReturn(Optional.of(encrypted(parent, "parent")));
        assertThat(service(resolver, configuration).findSecret("main", namespace, "TOKEN")).isEqualTo("parent");
        service(resolver, configuration).checkNamespaceAccess(namespace, parent);
        service(resolver, configuration).checkNamespaceAccess(namespace, namespace);
        assertThatThrownBy(() -> service(resolver, configuration).checkNamespaceAccess(namespace, namespace + ".child")).isInstanceOf(SecretException.class);
        assertThatThrownBy(() -> service(resolver, configuration).checkNamespaceAccess(namespace, parent + ".sibling")).isInstanceOf(SecretException.class);
        var exactOnly = new ManagedSecretConfiguration(false);
        var exact = service(new LocalManagedSecretResolver(repository, cipher, exactOnly), exactOnly);
        assertThat(exact.findSecret("main", namespace, "TOKEN")).isEqualTo("environment");
        assertThatThrownBy(() -> exact.checkNamespaceAccess(namespace, parent)).isInstanceOf(SecretException.class);
    }

    @ParameterizedTest @NullAndEmptySource
    @ValueSource(strings = {"_root", "-root", "company..team", ".company", "company.", "company/../team", "company._/team", "company.-/team",
        "company._internal\n", "company.-ops\r\n", "company. team", "company.%", "company.é", "Company._internal", "company.\u0000"})
    void shouldStillRejectInvalidNamespacesBeforeStorageOrFallback(String namespace) {
        assertThatIllegalArgumentException().isThrownBy(() -> resolver.find("main", namespace, "TOKEN"));
        verifyNoInteractions(repository);
    }

    @Test
    void shouldEnforceLengthBoundsAndNotBroadenTheCoreNamespaceContract() {
        for (String root : List.of("a", "0", "root_name", "root-name")) {
            for (String child : List.of("_", "-", "_internal", "-ops", "a", "0", "a_b", "a-b", "", "..", "a/b", "UPPER", "a\n")) {
                String namespace = root + "." + child;
                boolean valid = Pattern.matches(NamespaceInterface.ID_PATTERN, namespace);
                if (valid) assertThatCode(() -> SecretIdentifiers.validate("main", namespace)).doesNotThrowAnyException();
                else assertThatIllegalArgumentException().isThrownBy(() -> SecretIdentifiers.validate("main", namespace));
            }
        }
        assertThatIllegalArgumentException().isThrownBy(() -> SecretIdentifiers.validate("main", "a." + "_".repeat(149)));
    }

    private EncryptedSecret encrypted(String namespace, String value) {
        return cipher.encrypt(new SecretMetadata("main", namespace, "TOKEN", null, "v1", Instant.EPOCH, Instant.EPOCH), value);
    }

    private static SecretService service(ManagedSecretResolver resolver, ManagedSecretConfiguration config) throws Exception {
        var service = new SecretService(Optional.of(resolver), Optional.of(config));
        var field = SecretService.class.getDeclaredField("decodedSecrets");
        field.setAccessible(true);
        field.set(service, Map.of("TOKEN", "environment"));
        return service;
    }
}
