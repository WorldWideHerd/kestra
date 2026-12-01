package io.kestra.webserver.services.identity.oidc;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.stream.Collectors;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import io.kestra.core.serializers.JacksonMapper;
import io.kestra.core.utils.Hashing;

public final class OidcTestProvider implements AutoCloseable {
    public static final String CLIENT = "kestra-client";
    public static final String SECRET = "ClientSecretForTests1";
    public static final RSAKey KEY = key("key-1");
    public static final RSAKey NEXT_KEY = key("key-2");
    public final AtomicInteger metadataRequests = new AtomicInteger();
    public final AtomicInteger keyRequests = new AtomicInteger();
    public final AtomicInteger tokenRequests = new AtomicInteger();
    public volatile String subject = "external-user";
    public volatile RSAKey signingKey = KEY;
    public volatile List<RSAKey> publishedKeys = List.of(KEY.toPublicJWK());
    public volatile Consumer<ObjectNode> metadata = _ -> {};
    public volatile Function<Authorization, String> token = authorization -> signed(claims(authorization.nonce()));
    public volatile int metadataStatus = 200;
    public volatile int tokenStatus = 200;
    public volatile int keysStatus = 200;
    public volatile String metadataBody;
    public volatile String tokenBody;
    public volatile String contentType = "application/json";
    public volatile String redirectLocation;
    public final Map<String, AtomicInteger> requests = new ConcurrentHashMap<>();
    public volatile long delayMillis;
    public volatile long bodyDelayMillis;
    public volatile Map<String, String> lastTokenForm = Map.of();
    public volatile String lastAuthorization;
    public volatile String expectedClient = CLIENT;
    public volatile String expectedSecret = SECRET;
    private final Map<String, Authorization> codes = new ConcurrentHashMap<>();
    private final java.util.concurrent.ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
    private final HttpServer server;
    private final Clock clock;

    public OidcTestProvider(Clock clock) {
        this.clock = clock;
        try {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.setExecutor(executor);
            server.createContext("/", this::handle);
            server.start();
        } catch (IOException failure) {
            throw new IllegalStateException("The test identity provider could not start.", failure);
        }
    }

    public URI issuer() {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/realm");
    }

    public OidcConfiguration configuration() {
        return configuration(OidcConfiguration.ClientAuthentication.CLIENT_SECRET_BASIC);
    }

    public OidcConfiguration configuration(OidcConfiguration.ClientAuthentication authentication) {
        return new OidcConfiguration(URI.create("https://kestra.example/prefix"), true, java.time.Duration.ofMinutes(5), java.time.Duration.ofSeconds(2), 100,
            Map.of("company", new OidcConfiguration.Provider("Company SSO", issuer(), expectedClient,
                OidcConfiguration.ClientAuthentication.NONE == authentication ? null : expectedSecret, authentication, List.of("openid", "profile", "email"))));
    }

    public Map<String, Object> claims(String nonce) {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", issuer().toString());
        claims.put("sub", subject);
        claims.put("aud", expectedClient);
        claims.put("iat", clock.instant().getEpochSecond());
        claims.put("exp", clock.instant().plusSeconds(300).getEpochSecond());
        claims.put("nonce", nonce);
        return claims;
    }

    public String signed(Map<String, Object> claims) {
        return signed(signingKey, new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(signingKey.getKeyID()).build(), claims);
    }

    public static String signed(RSAKey key, JWSHeader header, Map<String, Object> claims) {
        try {
            JWSObject object = new JWSObject(header, new Payload(JacksonMapper.ofJson().writeValueAsString(claims)));
            object.sign(new RSASSASigner(key));
            return object.serialize();
        } catch (Exception failure) {
            throw new IllegalStateException("The test token could not be signed.", failure);
        }
    }

    public static String signedRaw(String header, String payload) throws Exception {
        String input = com.nimbusds.jose.util.Base64URL.encode(header) + "." + com.nimbusds.jose.util.Base64URL.encode(payload);
        var signature = java.security.Signature.getInstance("SHA256withRSA");
        signature.initSign(KEY.toRSAPrivateKey());
        signature.update(input.getBytes(StandardCharsets.US_ASCII));
        return input + "." + com.nimbusds.jose.util.Base64URL.encode(signature.sign());
    }

    public static Map<String, String> query(URI uri) {
        return form(uri.getRawQuery());
    }

    public static Map<String, String> form(String encoded) {
        Map<String, String> values = new LinkedHashMap<>();
        if (encoded == null || encoded.isEmpty()) return values;
        for (String part : encoded.split("&")) {
            String[] entry = part.split("=", 2);
            values.put(URLDecoder.decode(entry[0], StandardCharsets.UTF_8), entry.length == 1 ? "" : URLDecoder.decode(entry[1], StandardCharsets.UTF_8));
        }
        return values;
    }

    private void handle(HttpExchange exchange) throws IOException {
        try (exchange) {
            sleep(delayMillis);
            String path = exchange.getRequestURI().getPath();
            requests.computeIfAbsent(path, _ -> new AtomicInteger()).incrementAndGet();
            if (path.endsWith("/.well-known/openid-configuration")) {
                metadataRequests.incrementAndGet();
                ObjectNode body = JacksonMapper.ofJson().createObjectNode();
                body.put("issuer", issuer().toString());
                body.put("authorization_endpoint", issuer() + "/authorize");
                body.put("token_endpoint", issuer() + "/token");
                body.put("jwks_uri", issuer() + "/keys");
                body.putArray("response_types_supported").add("code");
                body.putArray("id_token_signing_alg_values_supported").add("RS256");
                body.putArray("token_endpoint_auth_methods_supported").add("client_secret_basic").add("client_secret_post").add("none");
                body.putArray("code_challenge_methods_supported").add("S256");
                metadata.accept(body);
                respond(exchange, metadataStatus, metadataBody == null ? body.toString() : metadataBody);
            } else if (path.endsWith("/authorize")) {
                Map<String, String> parameters = query(exchange.getRequestURI());
                String code = java.util.UUID.randomUUID().toString();
                var authorization = new Authorization(parameters.get("nonce"), parameters.get("code_challenge"), parameters.get("redirect_uri"), parameters.get("client_id"));
                codes.put(code, authorization);
                String redirect = authorization.redirectUri() + "?" + Map.of("code", code, "state", parameters.get("state"), "iss", issuer().toString()).entrySet().stream()
                    .map(entry -> URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8) + "=" + URLEncoder.encode(entry.getValue(), StandardCharsets.UTF_8)).collect(Collectors.joining("&"));
                exchange.getResponseHeaders().set("Location", redirect);
                exchange.sendResponseHeaders(302, -1);
            } else if (path.endsWith("/keys")) {
                keyRequests.incrementAndGet();
                respond(exchange, keysStatus, new JWKSet(publishedKeys.stream().map(key -> (com.nimbusds.jose.jwk.JWK) key).toList()).toString());
            } else if (path.endsWith("/token")) {
                tokenRequests.incrementAndGet();
                lastTokenForm = form(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                lastAuthorization = exchange.getRequestHeaders().getFirst("Authorization");
                Authorization authorization = codes.remove(lastTokenForm.getOrDefault("code", ""));
                if (tokenStatus != 200) {
                    respond(exchange, tokenStatus, tokenBody == null ? "{\"error\":\"provider-failure\"}" : tokenBody);
                    return;
                }
                String verifier = lastTokenForm.getOrDefault("code_verifier", "");
                String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(java.util.HexFormat.of().parseHex(Hashing.sha256Hex(verifier)));
                if (authorization == null || !authorization.challenge().equals(challenge) || !authorization.redirectUri().equals(lastTokenForm.get("redirect_uri")) || !expectedClient.equals(authorization.clientId())) {
                    respond(exchange, 400, "{\"error\":\"invalid_grant\"}");
                    return;
                }
                respond(exchange, 200, tokenBody == null ? JacksonMapper.ofJson().writeValueAsString(Map.of("id_token", token.apply(authorization), "access_token", "AccessTokenMustNotBeStored1", "token_type", "Bearer")) : tokenBody);
            } else {
                respond(exchange, 404, "{}");
            }
        }
    }

    private void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", contentType);
        if (redirectLocation != null) exchange.getResponseHeaders().set("Location", redirectLocation);
        exchange.sendResponseHeaders(status, bytes.length);
        sleep(bodyDelayMillis);
        exchange.getResponseBody().write(bytes);
    }

    private static void sleep(long millis) {
        if (millis <= 0) return;
        try {
            Thread.sleep(millis);
        } catch (InterruptedException failure) {
            Thread.currentThread().interrupt();
        }
    }

    private static RSAKey key(String id) {
        try {
            return new RSAKeyGenerator(2048).keyID(id).keyUse(KeyUse.SIGNATURE).generate();
        } catch (com.nimbusds.jose.JOSEException failure) {
            throw new IllegalStateException("The test signing key could not be generated.", failure);
        }
    }

    @Override
    public void close() {
        server.stop(0);
        executor.shutdownNow();
    }

    public record Authorization(String nonce, String challenge, String redirectUri, String clientId) {
    }
}
