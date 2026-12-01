package io.kestra.core.identity;

import java.time.Instant;

public record OidcFlow(String stateHash, String browserHash, String providerId, String nonce, String verifier,
    Instant expiresAt, Mode mode, String userId, String authVersion, String sessionHash, String configurationHash, String returnPath) {
    public enum Mode { LOGIN, LINK }

    @Override
    public String toString() {
        return "OidcFlow[stateHash=%s, mode=%s]".formatted(stateHash, mode);
    }
}
