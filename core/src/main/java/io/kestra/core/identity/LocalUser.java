package io.kestra.core.identity;

import java.time.Instant;
import java.util.List;

public record LocalUser(
    String id,
    String email,
    String name,
    String passwordSalt,
    String passwordHash,
    String authVersion,
    boolean owner,
    boolean disabled,
    Instant createdAt,
    LocalRole role,
    List<String> namespaces
) {
    public LocalUser {
        role = owner ? LocalRole.ADMIN : role == null ? LocalRole.VIEWER : role;
        namespaces = LocalRole.ADMIN == role ? List.of("*") : namespaces == null ? List.of() : List.copyOf(namespaces);
    }

    public LocalUser(String id, String email, String name, String passwordSalt, String passwordHash,
        String authVersion, boolean owner, boolean disabled, Instant createdAt) {
        this(id, email, name, passwordSalt, passwordHash, authVersion, owner, disabled, createdAt, LocalRole.VIEWER, List.of());
    }

    @Override
    public String toString() {
        return "LocalUser[id=%s]".formatted(id);
    }
}
