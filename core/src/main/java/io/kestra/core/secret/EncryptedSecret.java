package io.kestra.core.secret;

public record EncryptedSecret(SecretMetadata metadata, String keyId, String ciphertext) {
    @Override
    public String toString() {
        return "EncryptedSecret[redacted]";
    }
}
