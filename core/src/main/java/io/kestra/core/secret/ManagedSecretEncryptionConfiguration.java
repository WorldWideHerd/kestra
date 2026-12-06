package io.kestra.core.secret;

import java.util.Base64;
import java.util.Map;

import io.micronaut.context.annotation.ConfigurationProperties;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.convert.format.MapFormat;
import io.micronaut.core.naming.conventions.StringConvention;

@ConfigurationProperties(ManagedSecretConfiguration.PREFIX + ".encryption")
@Requires(property = ManagedSecretConfiguration.ENABLED, value = "true")
@Requires(property = "kestra.server-type", notEquals = "WORKER")
public record ManagedSecretEncryptionConfiguration(String activeKey,
    @MapFormat(keyFormat = StringConvention.RAW, transformation = MapFormat.MapTransformation.FLAT) Map<String, String> keys) {
    public ManagedSecretEncryptionConfiguration {
        keys = keys == null ? Map.of() : Map.copyOf(keys);
        if (activeKey == null || !keys.containsKey(activeKey) || keys.isEmpty() || keys.size() > 16) {
            throw new IllegalArgumentException("Configure an active managed-secret key and a keyring containing one to sixteen keys.");
        }
        for (var entry : keys.entrySet()) {
            boolean valid = entry.getKey().matches("[a-z0-9][a-z0-9_-]{0,31}");
            try {
                valid &= Base64.getDecoder().decode(entry.getValue()).length == 32;
            } catch (IllegalArgumentException failure) {
                valid = false;
            }
            if (!valid) throw new IllegalArgumentException("Managed-secret key ids must be lowercase identifiers and keys must be Base64-encoded 256-bit AES keys.");
        }
    }

    @Override
    public String toString() {
        return "ManagedSecretEncryptionConfiguration[redacted]";
    }
}
