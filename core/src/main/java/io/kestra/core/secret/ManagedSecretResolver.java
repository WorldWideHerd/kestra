package io.kestra.core.secret;

import java.util.Optional;

public interface ManagedSecretResolver {
    /** Resolves managed values only, including configured ancestors; absence permits the environment fallback. */
    Optional<String> find(String tenantId, String namespace, String key);
}
