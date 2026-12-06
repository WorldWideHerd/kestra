package io.kestra.core.secret;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;

import io.kestra.core.encryption.EncryptionService;

import io.micronaut.context.annotation.Requires;
import jakarta.inject.Singleton;

@Singleton
@Requires(beans = ManagedSecretEncryptionConfiguration.class)
public class ManagedSecretCipher {
    public static final int MAX_VALUE_BYTES = 65_536;
    private final ManagedSecretEncryptionConfiguration configuration;

    public ManagedSecretCipher(ManagedSecretEncryptionConfiguration configuration) {
        this.configuration = configuration;
    }

    public String activeKey() {
        return configuration.activeKey();
    }

    public EncryptedSecret encrypt(SecretMetadata metadata, String value) {
        if (value == null || value.getBytes(StandardCharsets.UTF_8).length > MAX_VALUE_BYTES) {
            throw new IllegalArgumentException("Secret values must contain at most 65536 UTF-8 bytes.");
        }
        if (!StandardCharsets.UTF_8.newEncoder().canEncode(value)) throw new IllegalArgumentException("Secret values must contain valid Unicode.");
        try {
            byte[] encrypted = EncryptionService.encrypt(configuration.keys().get(activeKey()), value.getBytes(StandardCharsets.UTF_8),
                associatedData(metadata.tenantId(), metadata.namespace(), metadata.key(), activeKey()));
            return new EncryptedSecret(metadata, activeKey(), Base64.getEncoder().encodeToString(encrypted));
        } catch (GeneralSecurityException failure) {
            throw new SecretException("The managed secret could not be encrypted.");
        }
    }

    public String decrypt(String tenantId, String namespace, String key, EncryptedSecret secret) {
        String material = configuration.keys().get(secret.keyId());
        try {
            if (material == null) throw new GeneralSecurityException();
            byte[] encoded = Base64.getDecoder().decode(secret.ciphertext());
            if (encoded.length < 28 || encoded.length > MAX_VALUE_BYTES + 28) throw new GeneralSecurityException();
            return new String(EncryptionService.decrypt(material, encoded, associatedData(tenantId, namespace, key, secret.keyId())), StandardCharsets.UTF_8);
        } catch (GeneralSecurityException | IllegalArgumentException failure) {
            throw new SecretException("The managed secret could not be decrypted.");
        }
    }

    private static byte[] associatedData(String tenantId, String namespace, String key, String keyId) {
        SecretIdentifiers.validate(tenantId, namespace);
        return ("managed-secret:v1\0" + (tenantId == null ? "" : tenantId) + "\0" + namespace + "\0" + SecretIdentifiers.key(key) + "\0" + keyId)
            .getBytes(StandardCharsets.UTF_8);
    }
}
