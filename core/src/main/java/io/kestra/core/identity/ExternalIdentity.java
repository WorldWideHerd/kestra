package io.kestra.core.identity;

import java.time.Instant;
import java.util.Objects;

import io.kestra.core.utils.Hashing;

public record ExternalIdentity(String issuer, String subject, String providerId, String userId, Instant createdAt) {
    public ExternalIdentity {
        Objects.requireNonNull(issuer);
        Objects.requireNonNull(subject);
        if (issuer.isBlank() || issuer.length() > 2048 || issuer.indexOf('\0') >= 0 || subject.isBlank() || subject.length() > 255 || subject.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("The external identity reference is invalid.");
        }
    }

    public String id() {
        return key(issuer, subject);
    }

    public static String key(String issuer, String subject) {
        return Hashing.sha256Hex(issuer + "\0" + subject);
    }

    @Override
    public String toString() {
        return "ExternalIdentity[id=%s]".formatted(id());
    }
}
