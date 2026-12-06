package io.kestra.core.secret;

import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.*;

class ManagedSecretCipherTest {
    private static final String OLD = Base64.getEncoder().encodeToString(new byte[32]);
    private static final String NEW = Base64.getEncoder().encodeToString("01234567890123456789012345678901".getBytes(java.nio.charset.StandardCharsets.UTF_8));
    private final ManagedSecretCipher old = cipher("old", Map.of("old", OLD));
    private final SecretMetadata metadata = new SecretMetadata("main", "company.team", "TOKEN", "description", "version", Instant.EPOCH, Instant.EPOCH);

    static Stream<String> values() {
        return Stream.of("", "ascii", "line\nline\r\n\t", "فارسی 中文 😀", "\u0000", "x".repeat(65_536), "😀".repeat(16_384));
    }

    @ParameterizedTest @MethodSource("values")
    void shouldEncryptEverySupportedValueIncludingEmptyAndExactByteLimit(String value) {
        var stored = old.encrypt(metadata, value);
        assertThat(old.decrypt("main", "company.team", "token", stored)).isEqualTo(value);
        assertThat(Base64.getDecoder().decode(stored.ciphertext())).hasSize(value.getBytes(java.nio.charset.StandardCharsets.UTF_8).length + 28);
        assertThat(stored.keyId()).isEqualTo("old");
        assertThat(stored.toString()).doesNotContain(stored.ciphertext());
        assertThat(old.encrypt(metadata, value).ciphertext()).isNotEqualTo(stored.ciphertext());
    }

    @ParameterizedTest @ValueSource(strings = {"ascii", "unicode", "surrogate", "null"})
    void shouldRejectInvalidValuesBeforeEncrypting(String kind) {
        String value = switch (kind) {
            case "ascii" -> "x".repeat(65_537);
            case "unicode" -> "😀".repeat(16_385);
            case "surrogate" -> "\ud800";
            default -> null;
        };
        assertThatIllegalArgumentException().isThrownBy(() -> old.encrypt(metadata, value));
    }

    @ParameterizedTest @ValueSource(strings = {"tenant", "namespace", "key", "key-id", "ciphertext", "tag", "truncated", "invalid-base64", "missing-key"})
    void shouldFailClosedWithUniformErrorsOnIdentityOrCiphertextTampering(String change) {
        var original = old.encrypt(metadata, "private-value");
        byte[] bytes = Base64.getDecoder().decode(original.ciphertext());
        if (change.equals("ciphertext")) bytes[12] ^= 1;
        if (change.equals("tag")) bytes[bytes.length - 1] ^= 1;
        var modified = new EncryptedSecret(metadata, change.equals("key-id") || change.equals("missing-key") ? "new" : "old",
            change.equals("truncated") ? Base64.getEncoder().encodeToString(new byte[27]) : change.equals("invalid-base64") ? "!" : Base64.getEncoder().encodeToString(bytes));
        var decryptor = change.equals("key-id") ? cipher("old", Map.of("old", OLD, "new", OLD)) : old;
        assertThatThrownBy(() -> decryptor.decrypt(change.equals("tenant") ? "other" : "main", change.equals("namespace") ? "company.other" : "company.team",
            change.equals("key") ? "OTHER" : "TOKEN", modified)).isInstanceOf(SecretException.class)
            .hasMessage("The managed secret could not be decrypted.").hasNoCause();
    }

    @Test
    void shouldReadOldKeysAndWriteOnlyTheActiveKeyDuringRotation() {
        var rotated = cipher("new", Map.of("old", OLD, "new", NEW));
        var before = old.encrypt(metadata, "value");
        assertThat(rotated.decrypt("main", "company.team", "TOKEN", before)).isEqualTo("value");
        var after = rotated.encrypt(metadata, rotated.decrypt("main", "company.team", "TOKEN", before));
        assertThat(after.keyId()).isEqualTo("new");
        assertThat(cipher("new", Map.of("new", NEW)).decrypt("main", "company.team", "TOKEN", after)).isEqualTo("value");
        assertThatThrownBy(() -> old.decrypt("main", "company.team", "TOKEN", after)).isInstanceOf(SecretException.class);
    }

    @Test
    void shouldRejectTheWrongMaterialEvenWhenItsKeyIdMatches() {
        var stored = old.encrypt(metadata, "value");
        assertThatThrownBy(() -> cipher("old", Map.of("old", NEW)).decrypt("main", "company.team", "TOKEN", stored)).isInstanceOf(SecretException.class);
    }

    @ParameterizedTest @NullAndEmptySource @ValueSource(strings = {"UPPER", "with.dot", "with space", "012345678901234567890123456789012"})
    void shouldRejectInvalidActiveKeyIds(String id) {
        var keys = new HashMap<String, String>();
        if (id != null) keys.put(id, OLD);
        assertThatIllegalArgumentException().isThrownBy(() -> new ManagedSecretEncryptionConfiguration(id, keys));
    }

    @ParameterizedTest @ValueSource(ints = {0, 1, 16, 24, 31, 33, 64})
    void shouldRequireExactly256BitEncryptionKeys(int size) {
        assertThatIllegalArgumentException().isThrownBy(() -> cipher("old", Map.of("old", Base64.getEncoder().encodeToString(new byte[size]))));
    }

    @Test
    void shouldRejectInvalidInactiveKeysMissingKeysAndOversizedKeyrings() {
        assertThatIllegalArgumentException().isThrownBy(() -> cipher("old", Map.of("old", OLD, "bad", "not-base64")));
        assertThatIllegalArgumentException().isThrownBy(() -> cipher("missing", Map.of("old", OLD)));
        assertThatIllegalArgumentException().isThrownBy(() -> new ManagedSecretEncryptionConfiguration("old", null));
        var many = new HashMap<String, String>();
        for (int i = 0; i < 17; i++) many.put("k" + i, OLD);
        assertThatIllegalArgumentException().isThrownBy(() -> cipher("k0", many));
    }

    @Test
    void shouldCopyAndRedactKeyringConfiguration() {
        var source = new HashMap<>(Map.of("old", OLD));
        var config = new ManagedSecretEncryptionConfiguration("old", source);
        source.clear();
        assertThat(config.keys()).containsEntry("old", OLD);
        assertThatThrownBy(() -> config.keys().clear()).isInstanceOf(UnsupportedOperationException.class);
        assertThat(config.toString()).doesNotContain(OLD);
    }

    private static ManagedSecretCipher cipher(String active, Map<String, String> keys) {
        return new ManagedSecretCipher(new ManagedSecretEncryptionConfiguration(active, keys));
    }
}
