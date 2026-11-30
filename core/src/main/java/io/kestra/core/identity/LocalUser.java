package io.kestra.core.identity;

import java.time.Instant;

public record LocalUser(
    String id,
    String email,
    String name,
    String passwordSalt,
    String passwordHash,
    String authVersion,
    boolean owner,
    boolean disabled,
    Instant createdAt
) {
    @Override
    public String toString() {
        return "LocalUser[id=%s]".formatted(id);
    }
}
