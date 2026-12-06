package io.kestra.core.secret;

import java.time.Instant;

public record SecretMetadata(String tenantId, String namespace, String key, String description, String version,
    Instant createdAt, Instant updatedAt) {
}
