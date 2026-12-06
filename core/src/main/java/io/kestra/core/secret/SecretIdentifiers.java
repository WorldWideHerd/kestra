package io.kestra.core.secret;

import java.util.Locale;
import java.util.regex.Pattern;

import io.kestra.core.utils.Hashing;
import io.kestra.core.models.namespaces.NamespaceInterface;
import io.kestra.core.validations.validator.TenantIdValidator;

public final class SecretIdentifiers {
    private static final Pattern NAMESPACE = Pattern.compile(NamespaceInterface.ID_PATTERN);
    private static final Pattern KEY = Pattern.compile("[A-Z0-9_][A-Z0-9_.-]{0,255}");

    private SecretIdentifiers() {
    }

    public static void validate(String tenantId, String namespace) {
        if (tenantId != null && !TenantIdValidator.isValid(tenantId)) throw new IllegalArgumentException("The secret tenant is invalid.");
        if (namespace == null || namespace.length() > 150 || !NAMESPACE.matcher(namespace).matches()) {
            throw new IllegalArgumentException("Provide a valid namespace of at most 150 characters.");
        }
    }

    public static String key(String value) {
        String normalized = value == null ? "" : value.toUpperCase(Locale.ROOT);
        if (!KEY.matcher(normalized).matches()) throw new IllegalArgumentException("Secret keys must contain one to 256 letters, digits, underscores, dots or hyphens.");
        return normalized;
    }

    public static String id(String tenantId, String namespace, String key) {
        validate(tenantId, namespace);
        return Hashing.sha256Hex((tenantId == null ? "" : tenantId) + "\0" + namespace + "\0" + key(key));
    }
}
