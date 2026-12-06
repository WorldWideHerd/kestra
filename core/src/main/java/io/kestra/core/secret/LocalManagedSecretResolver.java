package io.kestra.core.secret;

import java.util.Optional;

import io.micronaut.context.annotation.Requires;
import jakarta.inject.Singleton;

@Singleton
@Requires(beans = {ManagedSecretRepository.class, ManagedSecretCipher.class})
@Requires(property = "kestra.server-type", notEquals = "WORKER")
public class LocalManagedSecretResolver implements ManagedSecretResolver {
    private final ManagedSecretRepository repository;
    private final ManagedSecretCipher cipher;
    private final ManagedSecretConfiguration configuration;

    public LocalManagedSecretResolver(ManagedSecretRepository repository, ManagedSecretCipher cipher, ManagedSecretConfiguration configuration) {
        this.repository = repository;
        this.cipher = cipher;
        this.configuration = configuration;
    }

    @Override
    public Optional<String> find(String tenantId, String namespace, String key) {
        SecretIdentifiers.validate(tenantId, namespace);
        String canonical = SecretIdentifiers.key(key);
        try {
            for (String candidate : configuration.namespaces(namespace)) {
                var stored = repository.find(tenantId, candidate, canonical);
                if (stored.isPresent()) return Optional.of(cipher.decrypt(tenantId, candidate, canonical, stored.get()));
            }
            return Optional.empty();
        } catch (SecretException failure) {
            throw failure;
        } catch (RuntimeException failure) {
            throw new SecretException("Managed secrets are unavailable.");
        }
    }
}
