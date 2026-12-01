package io.kestra.webserver.services.identity.oidc;

import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OidcTokenValidatorTest {
    private static final Instant NOW = Instant.parse("2026-12-01T10:00:00Z");
    private static final String NONCE = "NonceMustNotBeDisclosed1";
    private final OidcTokenValidator validator = new OidcTokenValidator(Clock.fixed(NOW, ZoneOffset.UTC));
    private final OidcConfiguration.Provider provider = new OidcConfiguration.Provider("Company", URI.create("https://issuer.example/realm"), "client", "SecretClient1", null, null);
    private final JWKSet keys = new JWKSet(OidcTestProvider.KEY.toPublicJWK());

    @ParameterizedTest
    @ValueSource(strings = {"string-audience", "single-array", "multiple-audience", "no-kid", "no-typ", "jwt-typ", "application-jwt-typ", "extra-claims"})
    void shouldValidateSignedIdTokensWithoutTrustingProfileClaims(String variant) {
        var claims = claims();
        var header = new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(OidcTestProvider.KEY.getKeyID());
        if (variant.equals("single-array")) claims.put("aud", List.of("client"));
        if (variant.equals("multiple-audience")) {claims.put("aud", List.of("client", "other")); claims.put("azp", "client");}
        if (variant.equals("no-kid")) header.keyID(null);
        if (variant.equals("jwt-typ")) header.type(JOSEObjectType.JWT);
        if (variant.equals("application-jwt-typ")) header.type(new JOSEObjectType("application/jwt"));
        if (variant.equals("extra-claims")) {claims.put("roles", List.of("ADMIN")); claims.put("email", "owner@private.example"); claims.put("email_verified", true);}
        var principal = validator.validate(OidcTestProvider.signed(OidcTestProvider.KEY, header.build(), claims), provider, NONCE, keys);
        assertThat(principal.issuer()).isEqualTo(provider.issuer().toString());
        assertThat(principal.subject()).isEqualTo("Subject-CaseSensitive1");
        assertThat(principal.toString()).doesNotContain("Subject-CaseSensitive1", "owner@private.example");
    }

    @ParameterizedTest
    @MethodSource("invalidClaims")
    void shouldRejectMissingMalformedOrWrongClaims(String claim, Object value) {
        var claims = claims();
        if (value == null) claims.remove(claim); else claims.put(claim, value);
        invalid(OidcTestProvider.signed(OidcTestProvider.KEY, header(), claims), keys);
    }

    static Stream<Arguments> invalidClaims() {
        List<Arguments> result = new ArrayList<>();
        for (String claim : List.of("iss", "sub", "aud", "nonce", "iat", "exp")) result.add(Arguments.of(claim, null));
        for (Object issuer : List.of("https://evil.example/realm", "https://ISSUER.example/realm", "https://issuer.example/realm/", 5, List.of("https://issuer.example/realm"))) result.add(Arguments.of("iss", issuer));
        for (Object subject : List.of("", " ", "x".repeat(256), "user\nname", "user\u0000name", "mémber", 42, List.of("subject"))) result.add(Arguments.of("sub", subject));
        for (Object audience : List.of("other", "", 42, List.of(), List.of("client", 5), List.of("client", "client"), List.of("client", "other"))) result.add(Arguments.of("aud", audience));
        for (Object nonce : List.of("wrong", "", 42, List.of(NONCE))) result.add(Arguments.of("nonce", nonce));
        for (Object authorized : List.of("other", 42, List.of("client"))) result.add(Arguments.of("azp", authorized));
        for (String field : List.of("exp", "iat", "nbf", "auth_time")) {
            for (Object time : List.of("1796119200", 1.5, List.of(1), true, Long.MAX_VALUE)) result.add(Arguments.of(field, time));
        }
        result.add(Arguments.of("exp", NOW.minusSeconds(30).getEpochSecond()));
        result.add(Arguments.of("iat", NOW.plusSeconds(31).getEpochSecond()));
        result.add(Arguments.of("nbf", NOW.plusSeconds(31).getEpochSecond()));
        result.add(Arguments.of("auth_time", NOW.plusSeconds(31).getEpochSecond()));
        result.add(Arguments.of("exp", NOW.getEpochSecond()));
        return result.stream();
    }

    @ParameterizedTest
    @ValueSource(strings = {"expiry-grace", "iat-skew", "nbf-skew", "auth-time-skew"})
    void shouldAcceptOnlyTheConfiguredClockSkewBoundaries(String boundary) {
        var claims = claims();
        if (boundary.equals("expiry-grace")) {claims.put("iat", NOW.minusSeconds(60).getEpochSecond()); claims.put("exp", NOW.minusSeconds(29).getEpochSecond());}
        if (boundary.equals("iat-skew")) claims.put("iat", NOW.plusSeconds(30).getEpochSecond());
        if (boundary.equals("nbf-skew")) claims.put("nbf", NOW.plusSeconds(30).getEpochSecond());
        if (boundary.equals("auth-time-skew")) claims.put("auth_time", NOW.plusSeconds(30).getEpochSecond());
        assertThat(validator.validate(OidcTestProvider.signed(OidcTestProvider.KEY, header(), claims), provider, NONCE, keys).subject()).isEqualTo("Subject-CaseSensitive1");
    }

    @ParameterizedTest
    @ValueSource(strings = {"empty", "malformed", "oversized", "none", "tampered", "unknown-kid", "wrong-key", "private-key", "encryption-key", "duplicate-kid", "hmac", "crit", "jku", "jwk", "x5u", "access-token-type", "duplicate-claims", "duplicate-header", "trailing-claims"})
    void shouldRejectSignatureAndHeaderAttacksWithoutDisclosingTokenData(String attack) throws Exception {
        String valid = OidcTestProvider.signed(OidcTestProvider.KEY, header(), claims());
        String token = valid;
        JWKSet selectedKeys = keys;
        switch (attack) {
            case "empty" -> token = "";
            case "malformed" -> token = "SecretBrokenToken1";
            case "oversized" -> token = "SecretToken1".repeat(7000);
            case "none" -> token = "eyJhbGciOiJub25lIn0.e30.";
            case "tampered" -> {String[] parts = valid.split("\\."); token = parts[0] + ".e30." + parts[2];}
            case "unknown-kid" -> token = OidcTestProvider.signed(OidcTestProvider.KEY, new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("unknown").build(), claims());
            case "wrong-key" -> selectedKeys = new JWKSet(new com.nimbusds.jose.jwk.RSAKey.Builder(OidcTestProvider.NEXT_KEY.toRSAPublicKey()).keyID(OidcTestProvider.KEY.getKeyID()).build());
            case "private-key" -> selectedKeys = new JWKSet(OidcTestProvider.KEY);
            case "encryption-key" -> selectedKeys = new JWKSet(new com.nimbusds.jose.jwk.RSAKey.Builder(OidcTestProvider.KEY.toRSAPublicKey()).keyID(OidcTestProvider.KEY.getKeyID()).keyUse(KeyUse.ENCRYPTION).build());
            case "duplicate-kid" -> selectedKeys = new JWKSet(List.of(OidcTestProvider.KEY.toPublicJWK(), OidcTestProvider.KEY.toPublicJWK()));
            case "hmac" -> {var object = new JWSObject(new JWSHeader(JWSAlgorithm.HS256), new Payload(io.kestra.core.serializers.JacksonMapper.ofJson().writeValueAsString(claims()))); object.sign(new MACSigner(OidcTestProvider.KEY.toRSAPublicKey().getEncoded())); token = object.serialize();}
            case "crit" -> token = OidcTestProvider.signed(OidcTestProvider.KEY, new JWSHeader.Builder(JWSAlgorithm.RS256).criticalParams(Set.of("custom")).customParam("custom", true).build(), claims());
            case "jku", "jwk", "x5u" -> {
                Map<String, Object> values = new LinkedHashMap<>();
                values.put("alg", "RS256"); values.put("kid", OidcTestProvider.KEY.getKeyID());
                values.put(attack, attack.equals("jwk") ? OidcTestProvider.NEXT_KEY.toPublicJWK().toJSONObject() : "https://evil.example/keys");
                token = OidcTestProvider.signed(OidcTestProvider.KEY, JWSHeader.parse(values), claims());
            }
            case "access-token-type" -> token = OidcTestProvider.signed(OidcTestProvider.KEY, new JWSHeader.Builder(JWSAlgorithm.RS256).type(new JOSEObjectType("at+jwt")).build(), claims());
            case "duplicate-claims" -> {
                String json = io.kestra.core.serializers.JacksonMapper.ofJson().writeValueAsString(claims());
                var object = new JWSObject(header(), new Payload("{\"iss\":\"https://evil.example\"," + json.substring(1)));
                object.sign(new RSASSASigner(OidcTestProvider.KEY)); token = object.serialize();
            }
            case "duplicate-header" -> {
                token = OidcTestProvider.signedRaw("{\"alg\":\"HS256\",\"alg\":\"RS256\"}", io.kestra.core.serializers.JacksonMapper.ofJson().writeValueAsString(claims()));
            }
            case "trailing-claims" -> token = OidcTestProvider.signedRaw("{\"alg\":\"RS256\"}", io.kestra.core.serializers.JacksonMapper.ofJson().writeValueAsString(claims()) + " {}");
        }
        invalid(token, selectedKeys);
    }

    private void invalid(String token, JWKSet selectedKeys) {
        assertThatThrownBy(() -> validator.validate(token, provider, NONCE, selectedKeys)).isInstanceOfSatisfying(OidcException.class, failure -> {
            assertThat(failure.reason()).isEqualTo(OidcException.Reason.INVALID_TOKEN);
            assertThat(failure.getMessage()).isEqualTo("Single sign-on could not be completed.");
            assertThat(failure.getCause()).isNull();
        });
    }

    private Map<String, Object> claims() {
        var claims = new LinkedHashMap<String, Object>();
        claims.put("iss", provider.issuer().toString()); claims.put("sub", "Subject-CaseSensitive1"); claims.put("aud", "client");
        claims.put("iat", NOW.getEpochSecond()); claims.put("exp", NOW.plusSeconds(300).getEpochSecond()); claims.put("nonce", NONCE);
        return claims;
    }

    private static JWSHeader header() {
        return new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(OidcTestProvider.KEY.getKeyID()).build();
    }
}
