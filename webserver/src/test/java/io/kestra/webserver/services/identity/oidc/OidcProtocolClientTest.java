package io.kestra.webserver.services.identity.oidc;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;

import io.kestra.core.identity.OidcFlow;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OidcProtocolClientTest {
    private static final Instant NOW = Instant.parse("2026-12-01T10:00:00Z");
    private final Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
    private OidcTestProvider provider;
    private OidcProtocolClient client;

    @BeforeEach
    void startProvider() {
        provider = new OidcTestProvider(clock);
        client = new OidcProtocolClient(provider.configuration(), clock);
    }

    @AfterEach
    void stopProvider() {
        client.close();
        provider.close();
    }

    @Test
    void shouldSendTheRfc7636S256ChallengeWithoutSendingTheVerifierOrClientSecret() {
        String verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        URI uri = client.authorize("company", "s".repeat(43), flow(verifier));
        var query = OidcTestProvider.query(uri);
        assertThat(query).containsEntry("response_type", "code").containsEntry("code_challenge_method", "S256")
            .containsEntry("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
            .containsEntry("scope", "openid profile email").containsEntry("client_id", OidcTestProvider.CLIENT)
            .containsEntry("redirect_uri", "https://kestra.example/prefix/api/v1/identity/oidc/company/callback");
        assertThat(uri.toString()).doesNotContain(verifier, OidcTestProvider.SECRET, "client_secret");
    }

    @ParameterizedTest
    @EnumSource(OidcConfiguration.ClientAuthentication.class)
    void shouldExchangeTheCodeUsingOnlyTheConfiguredClientAuthenticationMethod(OidcConfiguration.ClientAuthentication authentication) throws Exception {
        client.close();
        provider.expectedClient = "client+id:&value";
        provider.expectedSecret = "Client+Secret:&Value1";
        client = new OidcProtocolClient(provider.configuration(authentication), clock);
        var flow = flow("v".repeat(43));
        String code = code(flow);
        var principal = client.exchange("company", code, provider.issuer().toString(), flow);
        assertThat(principal.subject()).isEqualTo(provider.subject);
        assertThat(provider.lastTokenForm).containsEntry("code", code).containsEntry("code_verifier", flow.verifier())
            .containsEntry("redirect_uri", "https://kestra.example/prefix/api/v1/identity/oidc/company/callback");
        if (OidcConfiguration.ClientAuthentication.CLIENT_SECRET_BASIC == authentication) {
            assertThat(new String(Base64.getDecoder().decode(provider.lastAuthorization.substring(6)), StandardCharsets.UTF_8)).isEqualTo("client%2Bid%3A%26value:Client%2BSecret%3A%26Value1");
            assertThat(provider.lastTokenForm).doesNotContainKeys("client_id", "client_secret");
        } else {
            assertThat(provider.lastAuthorization).isNull();
            assertThat(provider.lastTokenForm).containsEntry("client_id", provider.expectedClient);
            if (OidcConfiguration.ClientAuthentication.CLIENT_SECRET_POST == authentication) assertThat(provider.lastTokenForm).containsEntry("client_secret", provider.expectedSecret);
            else assertThat(provider.lastTokenForm).doesNotContainKey("client_secret");
        }
    }

    @Test
    void shouldCacheDiscoveryAndFetchNewSigningKeysWhenTheProviderRotatesKid() throws Exception {
        var flow = flow("v".repeat(43));
        assertThat(client.exchange("company", code(flow), null, flow).subject()).isEqualTo(provider.subject);
        provider.signingKey = OidcTestProvider.NEXT_KEY;
        provider.publishedKeys = List.of(OidcTestProvider.NEXT_KEY.toPublicJWK());
        assertThat(client.exchange("company", code(flow), null, flow).subject()).isEqualTo(provider.subject);
        assertThat(provider.metadataRequests.get()).isEqualTo(1);
        assertThat(provider.keyRequests.get()).isEqualTo(2);
    }

    @Test
    void shouldBoundUnknownKidRefreshesUnderRepeatedInvalidTokens() throws Exception {
        var flow = flow("v".repeat(43));
        client.exchange("company", code(flow), null, flow);
        var counter = new AtomicInteger();
        provider.token = authorization -> OidcTestProvider.signed(OidcTestProvider.KEY,
            new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("unknown-" + counter.incrementAndGet()).build(), provider.claims(authorization.nonce()));
        for (int i = 0; i < 8; i++) {
            String code = code(flow);
            assertThatThrownBy(() -> client.exchange("company", code, null, flow)).isInstanceOf(OidcException.class);
        }
        assertThat(provider.keyRequests.get()).isEqualTo(2);
    }

    @Test
    void shouldLetTheProviderRejectCodeReuseAndIncorrectPkceVerifiers() throws Exception {
        var flow = flow("v".repeat(43));
        String code = code(flow);
        client.exchange("company", code, null, flow);
        assertThatThrownBy(() -> client.exchange("company", code, null, flow)).isInstanceOf(OidcException.class);
        String fresh = code(flow);
        assertThatThrownBy(() -> client.exchange("company", fresh, null, flow("wrong".repeat(10)))).isInstanceOf(OidcException.class);
    }

    @ParameterizedTest
    @MethodSource("invalidMetadata")
    void shouldRejectUntrustedOrUnsupportedDiscoveryBeforeContactingTheTokenEndpoint(Consumer<ObjectNode> mutation) {
        provider.metadata = mutation;
        assertThatThrownBy(() -> client.authorize("company", "state", flow("verifier"))).isInstanceOf(OidcException.class);
        assertThat(provider.tokenRequests.get()).isZero();
    }

    static Stream<Arguments> invalidMetadata() {
        return Stream.<Consumer<ObjectNode>>of(
            node -> node.put("issuer", "https://evil.example"), node -> node.remove("issuer"), node -> node.put("issuer", 42),
            node -> node.remove("authorization_endpoint"), node -> node.remove("token_endpoint"), node -> node.remove("jwks_uri"),
            node -> node.put("authorization_endpoint", "http://remote.example/authorize"),
            node -> node.put("token_endpoint", "https://user:password@remote.example/token"),
            node -> node.put("jwks_uri", "javascript:alert(1)"), node -> node.put("jwks_uri", "https://example.com/keys#fragment"),
            node -> node.putArray("response_types_supported").add("token"), node -> node.putArray("id_token_signing_alg_values_supported").add("HS256"),
            node -> node.putArray("code_challenge_methods_supported").add("plain"),
            node -> node.putArray("token_endpoint_auth_methods_supported").add("none"),
            node -> node.put("authorization_response_iss_parameter_supported", "true")
        ).map(Arguments::of);
    }

    @Test
    void shouldRequireTheAuthorizationResponseIssuerWhenAdvertisedAndRejectMixupsBeforeSendingSecrets() throws Exception {
        provider.metadata = node -> node.put("authorization_response_iss_parameter_supported", true);
        var flow = flow("v".repeat(43));
        String code = code(flow);
        assertThatThrownBy(() -> client.exchange("company", code, null, flow)).isInstanceOf(OidcException.class);
        assertThatThrownBy(() -> client.exchange("company", code, "https://evil.example", flow)).isInstanceOf(OidcException.class);
        assertThat(provider.tokenRequests.get()).isZero();
        assertThat(client.exchange("company", code, provider.issuer().toString(), flow).subject()).isEqualTo(provider.subject);
    }

    @ParameterizedTest
    @ValueSource(strings = {"{}", "{\"id_token\":null}", "{\"id_token\":42}", "{\"id_token\":\"\"}", "not-json", "[]", "{\"id_token\":\"a\",\"id_token\":\"b\"}"})
    void shouldRejectMalformedTokenResponsesWithoutLeakingTheirBody(String body) throws Exception {
        provider.tokenBody = body;
        var flow = flow("v".repeat(43));
        String code = code(flow);
        assertThatThrownBy(() -> client.exchange("company", code, null, flow)).isInstanceOfSatisfying(OidcException.class, failure -> {
            assertThat(failure.getMessage()).isEqualTo("Single sign-on could not be completed.");
            assertThat(failure.getCause()).isNull();
        });
    }

    @ParameterizedTest
    @ValueSource(ints = {301, 302, 307, 400, 401, 403, 429, 500, 503})
    void shouldFailClosedOnProviderErrorsAndNeverFollowCredentialBearingRedirects(int status) throws Exception {
        var flow = flow("v".repeat(43));
        String code = code(flow);
        provider.tokenStatus = status;
        provider.redirectLocation = provider.issuer() + "/leak";
        assertThatThrownBy(() -> client.exchange("company", code, null, flow)).isInstanceOf(OidcException.class);
        assertThat(provider.requests).doesNotContainKey("/realm/leak");
    }

    @ParameterizedTest
    @ValueSource(strings = {"oversized", "wrong-content-type", "malformed-json", "headers-timeout", "body-timeout", "redirect"})
    void shouldBoundDiscoveryResponsesAndBothHeaderAndBodyWaits(String failure) {
        client.close();
        var configuration = provider.configuration();
        client = new OidcProtocolClient(new OidcConfiguration(configuration.baseUrl(), true, configuration.flowTtl(), Duration.ofMillis(200), 100, configuration.providers()), clock);
        switch (failure) {
            case "oversized" -> provider.metadataBody = "x".repeat(262145);
            case "wrong-content-type" -> provider.contentType = "text/html";
            case "malformed-json" -> provider.metadataBody = "{invalid SecretProviderResponse1";
            case "headers-timeout" -> provider.delayMillis = 2000;
            case "body-timeout" -> provider.bodyDelayMillis = 2000;
            case "redirect" -> {provider.metadataStatus = 302; provider.redirectLocation = provider.issuer() + "/leak";}
        }
        long start = System.nanoTime();
        assertThatThrownBy(() -> client.authorize("company", "state", flow("verifier"))).isInstanceOf(OidcException.class);
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(2));
        assertThat(provider.requests).doesNotContainKey("/realm/leak");
    }

    @Test
    void shouldUseTheBasicDefaultAndStillRequireS256WhenOptionalDiscoveryFieldsAreAbsent() {
        provider.metadata = node -> {node.remove("token_endpoint_auth_methods_supported"); node.remove("code_challenge_methods_supported");};
        assertThatCode(() -> client.authorize("company", "state", flow("verifier"))).doesNotThrowAnyException();
    }

    @Test
    void shouldRejectTrailingJsonAfterOtherwiseValidDiscoveryMetadata() {
        provider.metadata = node -> provider.metadataBody = node + " {}";
        assertThatThrownBy(() -> client.authorize("company", "state", flow("verifier")))
            .isInstanceOfSatisfying(OidcException.class, failure -> assertThat(failure.reason()).isEqualTo(OidcException.Reason.INVALID_METADATA));
    }

    @Test
    void shouldRejectTrailingJsonAfterAnOtherwiseValidTokenResponse() throws Exception {
        var flow = flow("v".repeat(43));
        String code = code(flow);
        provider.tokenBody = io.kestra.core.serializers.JacksonMapper.ofJson().writeValueAsString(Map.of("id_token", provider.signed(provider.claims(flow.nonce())))) + " {}";
        assertThatThrownBy(() -> client.exchange("company", code, null, flow))
            .isInstanceOfSatisfying(OidcException.class, failure -> assertThat(failure.reason()).isEqualTo(OidcException.Reason.INVALID_TOKEN));
        assertThat(provider.keyRequests.get()).isZero();
    }

    private String code(OidcFlow flow) throws Exception {
        URI uri = client.authorize("company", "s".repeat(43), flow);
        try (var browser = HttpClient.newHttpClient()) {
            var response = browser.send(HttpRequest.newBuilder(uri).GET().build(), HttpResponse.BodyHandlers.discarding());
            return OidcTestProvider.query(URI.create(response.headers().firstValue("Location").orElseThrow())).get("code");
        }
    }

    private static OidcFlow flow(String verifier) {
        return new OidcFlow("state-hash", "browser-hash", "company", "nonce", verifier, NOW.plusSeconds(300), OidcFlow.Mode.LOGIN, null, null, null, "configuration", "/");
    }
}
