package io.kestra.core.secret;

import java.io.IOException;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;
import java.util.Locale;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.stream.Collectors;

import jakarta.annotation.PostConstruct;
import jakarta.inject.Singleton;
import jakarta.inject.Inject;
import lombok.extern.slf4j.Slf4j;

/**
 * Resolves secret values, on a worker as well as on any other server, so it must not depend on a bean a worker
 * lacks; listing secrets belongs to the webserver's {@code SecretListingService}.
 */
@Singleton
@Slf4j
public class SecretService {
    private static final String SECRET_PREFIX = "SECRET_";

    private Map<String, String> decodedSecrets;
    private final Optional<ManagedSecretResolver> managed;
    private final Optional<ManagedSecretConfiguration> managedConfiguration;

    public SecretService() {
        this(Optional.empty(), Optional.empty());
    }

    @Inject
    public SecretService(Optional<ManagedSecretResolver> managed, Optional<ManagedSecretConfiguration> managedConfiguration) {
        this.managed = managed;
        this.managedConfiguration = managedConfiguration;
        if (managedConfiguration.isPresent() && managed.isEmpty()) throw new IllegalStateException("Managed secrets require a configured secret resolver and a supported persistent repository.");
    }

    public void checkNamespaceAccess(String flowNamespace, String namespace) {
        if (managedConfiguration.isPresent() && !managedConfiguration.get().namespaces(flowNamespace).contains(namespace)) {
            throw new SecretException("Managed secrets can only be read from the flow namespace or an inherited namespace.");
        }
    }

    @PostConstruct
    private void postConstruct() {
        this.decode();
    }

    public void decode() {
        decodedSecrets = System.getenv().entrySet().stream()
            .filter(entry -> entry.getKey().startsWith(SECRET_PREFIX)).<Map.Entry<String, String>> mapMulti((entry, consumer) ->
            {
                try {
                    String value = entry.getValue().replaceAll("\\R", "");
                    consumer.accept(Map.entry(entry.getKey(), new String(Base64.getDecoder().decode(value), StandardCharsets.UTF_8)));
                } catch (Exception e) {
                    log.error("Could not decode secret '{}', make sure it is Base64-encoded: {}", entry.getKey(), e.getMessage());
                }
            })
            .collect(
                Collectors.toMap(
                    entry -> entry.getKey().substring(SECRET_PREFIX.length()).toUpperCase(Locale.ROOT),
                    Map.Entry::getValue
                )
            );
    }

    public String findSecret(String tenantId, String namespace, String key) throws SecretNotFoundException, IOException {
        if (managed.isPresent()) {
            var value = managed.get().find(tenantId, namespace, key);
            if (value.isPresent()) return value.get();
        }
        String secret = decodedSecrets.get(key.toUpperCase(Locale.ROOT));
        if (secret == null) {
            throw new SecretNotFoundException("Cannot find secret for key '" + key + "'.");
        }
        return secret;
    }

    /**
     * Finds the secret in full mode, as a value plus metadata.
     * The default returns the value with empty metadata. Multi-field secret managers override this to add metadata.
     */
    public SecretObject findSecretObject(String tenantId, String namespace, String key) throws SecretNotFoundException, IOException {
        return new SecretObject(findSecret(tenantId, namespace, key));
    }

    public Set<String> environmentSecretKeys() {
        return decodedSecrets.keySet();
    }
}
