package io.kestra.core.identity;

import java.time.Instant;
import java.util.List;

public record LocalServiceAccount(String id, String name, String description, LocalRole role, List<String> namespaces,
    boolean disabled, String version, Instant createdAt, Instant updatedAt) {
    public LocalServiceAccount {
        namespaces = List.copyOf(namespaces);
    }

    public LocalUser principal(List<String> grants, boolean write) {
        return new LocalUser(id, "service-account:" + id, name, null, null, version, false, disabled, createdAt,
            write && LocalRole.EDITOR == role ? LocalRole.EDITOR : LocalRole.VIEWER, grants);
    }
}
