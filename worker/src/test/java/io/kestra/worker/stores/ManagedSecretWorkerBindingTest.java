package io.kestra.worker.stores;

import java.util.Map;
import io.kestra.core.secret.*;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.env.PropertySource;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import static org.assertj.core.api.Assertions.*;

class ManagedSecretWorkerBindingTest {
    @ParameterizedTest @ValueSource(booleans = {true, false})
    void shouldEnableTheRpcResolverWithoutLoadingRepositoryOrEncryptionKeysOnWorkers(boolean enabled) {
        try (var context = ApplicationContext.run(PropertySource.of("managed-secret-worker-test", Map.of(
            "kestra.server-type", "WORKER", "kestra.secret.store.enabled", enabled)))) {
            assertThat(context.containsBean(GrpcManagedSecretResolver.class)).isEqualTo(enabled);
            assertThat(context.containsBean(LocalManagedSecretResolver.class)).isFalse();
            assertThat(context.containsBean(ManagedSecretEncryptionConfiguration.class)).isFalse();
            assertThat(context.containsBean(ManagedSecretCipher.class)).isFalse();
            assertThat(context.containsBean(ManagedSecretRepository.class)).isFalse();
            if (enabled) assertThat(context.getBean(ManagedSecretConfiguration.class).inheritanceEnabled()).isTrue();
        }
    }
}
