package io.kestra.core.identity;

import java.time.Instant;

public record LocalSession(String tokenHash, String userId, String authVersion, Instant expiresAt) {
}
