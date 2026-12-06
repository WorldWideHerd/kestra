package io.kestra.core.secret;

import java.util.Map;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.env.PropertySource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import static org.assertj.core.api.Assertions.*;

class ManagedSecretConfigurationTest {
    @ParameterizedTest @ValueSource(strings = {"v1", "key-v1", "key_v1"})
    void shouldBindTheKeyringAndDefaultInheritanceFromDeploymentConfiguration(String id) {
        try (var context = ApplicationContext.run(PropertySource.of("managed-secret-config-test", Map.of(
            "kestra.server-type", "STANDALONE", "kestra.secret.store.enabled", true,
            "kestra.secret.store.encryption.active-key", id, "kestra.secret.store.encryption.keys." + id, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")))) {
            assertThat(context.getBean(ManagedSecretConfiguration.class).inheritanceEnabled()).isTrue();
            var keys = context.getBean(ManagedSecretEncryptionConfiguration.class);
            assertThat(keys.activeKey()).isEqualTo(id);
            assertThat(keys.keys()).containsOnlyKeys(id);
            assertThat(context.getBean(ManagedSecretCipher.class).activeKey()).isEqualTo(id);
        }
    }

    @Test
    void shouldHonorAnExplicitlyDisabledInheritanceSetting() {
        try (var context = ApplicationContext.run(PropertySource.of("managed-secret-config-test", Map.of(
            "kestra.server-type", "WORKER", "kestra.secret.store.enabled", true, "kestra.secret.store.inheritance-enabled", false)))) {
            assertThat(context.getBean(ManagedSecretConfiguration.class).inheritanceEnabled()).isFalse();
            assertThat(context.containsBean(ManagedSecretEncryptionConfiguration.class)).isFalse();
        }
    }

    @Test
    void shouldNotLoadTheStoreOrRequireEncryptionKeysByDefault() {
        try (var context = ApplicationContext.run(PropertySource.of("managed-secret-config-test", Map.of("kestra.server-type", "STANDALONE")))) {
            assertThat(context.containsBean(ManagedSecretConfiguration.class)).isFalse();
            assertThat(context.containsBean(ManagedSecretEncryptionConfiguration.class)).isFalse();
            assertThat(context.containsBean(ManagedSecretCipher.class)).isFalse();
        }
    }
}
