package io.kestra.webserver.services.identity.oidc;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.ParseException;
import java.time.Clock;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyOperation;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.SignedJWT;

import io.kestra.core.serializers.JacksonMapper;

public class OidcTokenValidator {
    public static final int MAX_TOKEN_LENGTH = 65_536;
    private static final ObjectMapper JSON = JacksonMapper.ofJson().copy().enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION).enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private final Clock clock;

    public OidcTokenValidator(Clock clock) {
        this.clock = clock;
    }

    public Principal validate(String token, OidcConfiguration.Provider provider, String nonce, JWKSet keys) {
        try {
            if (token == null || token.length() > MAX_TOKEN_LENGTH) throw invalid();
            SignedJWT jwt = SignedJWT.parse(token);
            JsonNode header = JSON.readTree(jwt.getHeader().toBase64URL().decodeToString());
            JsonNode claims = JSON.readTree(jwt.getPayload().toString());
            if (header == null || claims == null || !header.isObject() || !claims.isObject() || !JWSAlgorithm.RS256.equals(jwt.getHeader().getAlgorithm()) ||
                header.has("jku") || header.has("jwk") || header.has("x5u") || header.has("crit") ||
                header.has("b64") && !header.get("b64").asBoolean() ||
                header.has("typ") && !List.of("JWT", "application/jwt").contains(text(header, "typ"))) throw invalid();
            String kid = jwt.getHeader().getKeyID();
            if (kid != null && kid.length() > 256 || keys.getKeys().size() > 100) throw invalid();
            List<RSAKey> candidates = keys.getKeys().stream().filter(key -> key instanceof RSAKey).map(key -> (RSAKey) key)
                .filter(key -> !key.isPrivate() && (kid == null || kid.equals(key.getKeyID())))
                .filter(key -> key.getKeyUse() == null || KeyUse.SIGNATURE.equals(key.getKeyUse()))
                .filter(key -> key.getKeyOperations() == null || key.getKeyOperations().contains(KeyOperation.VERIFY))
                .filter(key -> key.getAlgorithm() == null || JWSAlgorithm.RS256.equals(key.getAlgorithm())).toList();
            if (kid != null && candidates.size() > 1) throw invalid();
            boolean verified = false;
            for (RSAKey key : candidates) {
                if (key.toRSAPublicKey().getModulus().bitLength() >= 2048 && jwt.verify(new RSASSAVerifier(key))) {
                    verified = true;
                    break;
                }
            }
            if (!verified) throw invalid();
            String issuer = text(claims, "iss");
            String subject = text(claims, "sub");
            if (!provider.issuer().toString().equals(issuer) || subject == null || subject.isBlank() || subject.length() > 255 ||
                subject.chars().anyMatch(c -> c < 32 || c > 126) || !same(nonce, text(claims, "nonce"))) throw invalid();
            List<String> audiences = new ArrayList<>();
            JsonNode audience = claims.get("aud");
            if (audience != null && audience.isTextual()) audiences.add(audience.asText());
            else if (audience != null && audience.isArray() && audience.size() <= 20) {
                for (JsonNode value : audience) {
                    if (!value.isTextual()) throw invalid();
                    audiences.add(value.asText());
                }
            }
            if (!audiences.contains(provider.clientId()) || new HashSet<>(audiences).size() != audiences.size() ||
                audiences.size() > 1 && !provider.clientId().equals(text(claims, "azp")) ||
                claims.has("azp") && !provider.clientId().equals(text(claims, "azp"))) throw invalid();
            Instant now = clock.instant();
            Instant issued = timestamp(claims, "iat");
            Instant expires = timestamp(claims, "exp");
            if (!expires.isAfter(now.minusSeconds(30)) || issued.isAfter(now.plusSeconds(30)) || !expires.isAfter(issued) ||
                claims.has("nbf") && timestamp(claims, "nbf").isAfter(now.plusSeconds(30)) ||
                claims.has("auth_time") && timestamp(claims, "auth_time").isAfter(now.plusSeconds(30))) throw invalid();
            return new Principal(issuer, subject);
        } catch (OidcException failure) {
            throw failure;
        } catch (IOException | ParseException | JOSEException | DateTimeException | IllegalArgumentException failure) {
            throw invalid();
        }
    }

    private static Instant timestamp(JsonNode object, String field) {
        JsonNode value = object.get(field);
        if (value == null || !value.isIntegralNumber() || !value.canConvertToLong()) throw invalid();
        return Instant.ofEpochSecond(value.longValue());
    }

    private static String text(JsonNode object, String field) {
        JsonNode value = object.get(field);
        return value != null && value.isTextual() ? value.textValue() : null;
    }

    private static boolean same(String expected, String actual) {
        return expected != null && actual != null && MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8), actual.getBytes(StandardCharsets.UTF_8));
    }

    private static OidcException invalid() {
        return new OidcException(OidcException.Reason.INVALID_TOKEN);
    }

    public record Principal(String issuer, String subject) {
        @Override
        public String toString() {
            return "OidcPrincipal[verified]";
        }
    }
}
