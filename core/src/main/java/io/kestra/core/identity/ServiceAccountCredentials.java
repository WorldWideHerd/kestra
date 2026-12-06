package io.kestra.core.identity;

import java.util.List;

public record ServiceAccountCredentials(LocalServiceAccount account, ServiceAccountToken token) {
    public LocalUser principal() {
        List<String> grants = token.namespaces().stream().flatMap(requested -> account.namespaces().stream()
            .flatMap(allowed -> {
                if (contains(allowed, requested)) return java.util.stream.Stream.of(requested);
                if (contains(requested, allowed)) return java.util.stream.Stream.of(allowed);
                return java.util.stream.Stream.<String>empty();
            })).distinct().sorted().toList();
        return account.principal(grants, token.scopes().contains(ApiTokenScope.WRITE));
    }

    public static boolean contains(String grant, String namespace) {
        return "*".equals(grant) || namespace.equals(grant) || namespace.startsWith(grant + ".");
    }
}
