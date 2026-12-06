package io.kestra.core.identity;

import java.time.Instant;
import java.util.List;
import java.util.Set;

public record ServiceAccountToken(String id, String accountId, String name, String tokenHash, String accountVersion,
    Set<ApiTokenScope> scopes, List<String> namespaces, Instant createdAt, Instant expiresAt, Instant revokedAt) {
    public ServiceAccountToken {
        scopes = Set.copyOf(scopes);
        namespaces = List.copyOf(namespaces);
    }

    @Override
    public String toString() {
        return "ServiceAccountToken[id=%s, accountId=%s]".formatted(id, accountId);
    }
}
