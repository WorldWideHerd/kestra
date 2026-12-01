package io.kestra.webserver.services.identity.oidc;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.stream.Collectors;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.SignedJWT;

import io.kestra.core.identity.OidcFlow;
import io.kestra.core.serializers.JacksonMapper;
import io.kestra.core.utils.Hashing;
import io.kestra.webserver.services.identity.IdentityService;

import io.micronaut.context.annotation.Requires;
import jakarta.annotation.PreDestroy;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;

@Singleton
@Requires(beans = IdentityService.class)
@Requires(property = "kestra.server.identity.oidc.enabled", value = "true")
public class OidcProtocolClient {
    private static final int MAX_RESPONSE_BYTES = 262_144;
    private static final ObjectMapper JSON = JacksonMapper.ofJson().copy().enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION).enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private final OidcConfiguration configuration;
    private final Clock clock;
    private final HttpClient http;
    private final OidcTokenValidator validator;
    private final Cache<String, Discovery> metadata = Caffeine.newBuilder().maximumSize(16).expireAfterWrite(Duration.ofMinutes(5)).build();
    private final Cache<String, Keys> keySets = Caffeine.newBuilder().maximumSize(16).expireAfterWrite(Duration.ofMinutes(5)).build();

    @Inject
    public OidcProtocolClient(OidcConfiguration configuration) {
        this(configuration, Clock.systemUTC());
    }

    OidcProtocolClient(OidcConfiguration configuration, Clock clock) {
        this.configuration = configuration;
        this.clock = clock;
        this.http = HttpClient.newBuilder().connectTimeout(configuration.requestTimeout()).followRedirects(HttpClient.Redirect.NEVER).build();
        this.validator = new OidcTokenValidator(clock);
    }

    public URI authorize(String providerId, String state, OidcFlow flow) {
        var provider = provider(providerId);
        Map<String, String> parameters = new LinkedHashMap<>();
        parameters.put("response_type", "code");
        parameters.put("client_id", provider.clientId());
        parameters.put("redirect_uri", configuration.callbackUri(providerId).toString());
        parameters.put("scope", String.join(" ", provider.scopes()));
        parameters.put("state", state);
        parameters.put("nonce", flow.nonce());
        parameters.put("code_challenge", Base64.getUrlEncoder().withoutPadding().encodeToString(java.util.HexFormat.of().parseHex(Hashing.sha256Hex(flow.verifier()))));
        parameters.put("code_challenge_method", "S256");
        return URI.create(discovery(providerId).authorizationEndpoint() + "?" + form(parameters));
    }

    public OidcTokenValidator.Principal exchange(String providerId, String code, String responseIssuer, OidcFlow flow) {
        var provider = provider(providerId);
        var discovery = discovery(providerId);
        if (responseIssuer != null && !provider.issuer().toString().equals(responseIssuer) || responseIssuer == null && discovery.responseIssuerRequired()) {
            throw new OidcException(OidcException.Reason.INVALID_REQUEST);
        }
        Map<String, String> parameters = new LinkedHashMap<>();
        parameters.put("grant_type", "authorization_code");
        parameters.put("code", code);
        parameters.put("redirect_uri", configuration.callbackUri(providerId).toString());
        parameters.put("code_verifier", flow.verifier());
        var request = HttpRequest.newBuilder(discovery.tokenEndpoint()).timeout(configuration.requestTimeout())
            .header("Content-Type", "application/x-www-form-urlencoded").header("Accept", "application/json");
        if (OidcConfiguration.ClientAuthentication.CLIENT_SECRET_BASIC == provider.clientAuthentication()) {
            String credentials = encode(provider.clientId()) + ":" + encode(provider.clientSecret());
            request.header("Authorization", "Basic " + Base64.getEncoder().encodeToString(credentials.getBytes(StandardCharsets.UTF_8)));
        } else {
            parameters.put("client_id", provider.clientId());
            if (OidcConfiguration.ClientAuthentication.CLIENT_SECRET_POST == provider.clientAuthentication()) parameters.put("client_secret", provider.clientSecret());
        }
        JsonNode response = json(request.POST(HttpRequest.BodyPublishers.ofString(form(parameters))).build(), OidcException.Reason.INVALID_TOKEN);
        String idToken = text(response, "id_token", OidcException.Reason.INVALID_TOKEN);
        Keys keys = keySets.get(providerId, _ -> new Keys(loadKeys(discovery.jwksUri())));
        try {
            return validator.validate(idToken, provider, flow.nonce(), keys.value);
        } catch (OidcException failure) {
            if (OidcException.Reason.INVALID_TOKEN != failure.reason() || !unknownKid(idToken, keys.value)) throw failure;
            synchronized (keys) {
                if (keys.lastRefresh == null || !clock.instant().isBefore(keys.lastRefresh.plusSeconds(1))) {
                    keys.lastRefresh = clock.instant();
                    keys.value = loadKeys(discovery.jwksUri());
                }
            }
            return validator.validate(idToken, provider, flow.nonce(), keys.value);
        }
    }

    private Discovery discovery(String id) {
        var provider = provider(id);
        return metadata.get(id, _ -> {
            String issuer = provider.issuer().toString();
            URI uri = URI.create(issuer + (issuer.endsWith("/") ? "" : "/") + ".well-known/openid-configuration");
            JsonNode document = json(HttpRequest.newBuilder(uri).timeout(configuration.requestTimeout()).GET().build(), OidcException.Reason.INVALID_METADATA);
            try {
                if (!issuer.equals(text(document, "issuer", OidcException.Reason.INVALID_METADATA)) ||
                    !contains(document, "response_types_supported", "code") || !contains(document, "id_token_signing_alg_values_supported", "RS256") ||
                    document.has("code_challenge_methods_supported") && !contains(document, "code_challenge_methods_supported", "S256")) throw new IllegalArgumentException();
                String auth = switch (provider.clientAuthentication()) {
                    case CLIENT_SECRET_BASIC -> "client_secret_basic";
                    case CLIENT_SECRET_POST -> "client_secret_post";
                    case NONE -> "none";
                };
                if (document.has("token_endpoint_auth_methods_supported") ? !contains(document, "token_endpoint_auth_methods_supported", auth) : !auth.equals("client_secret_basic")) {
                    throw new IllegalArgumentException();
                }
                URI authorization = endpoint(document, "authorization_endpoint");
                URI token = endpoint(document, "token_endpoint");
                URI jwks = endpoint(document, "jwks_uri");
                JsonNode responseIssuer = document.get("authorization_response_iss_parameter_supported");
                if (responseIssuer != null && !responseIssuer.isBoolean()) throw new IllegalArgumentException();
                return new Discovery(authorization, token, jwks, responseIssuer != null && responseIssuer.booleanValue());
            } catch (IllegalArgumentException failure) {
                throw new OidcException(OidcException.Reason.INVALID_METADATA);
            }
        });
    }

    private URI endpoint(JsonNode document, String field) {
        URI uri = URI.create(text(document, field, OidcException.Reason.INVALID_METADATA));
        configuration.validateEndpoint(uri);
        return uri;
    }

    private OidcConfiguration.Provider provider(String id) {
        var provider = configuration.providers().get(id);
        if (provider == null) throw new OidcException(OidcException.Reason.INVALID_REQUEST);
        return provider;
    }

    private JWKSet loadKeys(URI uri) {
        var document = json(HttpRequest.newBuilder(uri).timeout(configuration.requestTimeout()).GET().build(), OidcException.Reason.INVALID_METADATA);
        try {
            JWKSet keys = JWKSet.parse(document.toString());
            if (keys.getKeys().isEmpty() || keys.getKeys().size() > 100) throw new OidcException(OidcException.Reason.INVALID_METADATA);
            return keys;
        } catch (java.text.ParseException failure) {
            throw new OidcException(OidcException.Reason.INVALID_METADATA);
        }
    }

    private JsonNode json(HttpRequest request, OidcException.Reason invalidBody) {
        var pending = http.sendAsync(request, HttpResponse.BodyHandlers.limiting(HttpResponse.BodyHandlers.ofByteArray(), MAX_RESPONSE_BYTES));
        try {
            var response = pending.get(configuration.requestTimeout().toMillis(), TimeUnit.MILLISECONDS);
            if (response.statusCode() != 200) throw new OidcException(response.statusCode() < 500 && request.method().equals("POST") ? OidcException.Reason.INVALID_TOKEN : OidcException.Reason.PROVIDER_UNAVAILABLE);
            String type = response.headers().firstValue("Content-Type").orElse("").split(";", 2)[0].trim().toLowerCase(java.util.Locale.ROOT);
            if (!type.equals("application/json") && !type.endsWith("+json")) throw new OidcException(invalidBody);
            JsonNode node = JSON.readTree(response.body());
            if (node == null || !node.isObject()) throw new OidcException(invalidBody);
            return node;
        } catch (InterruptedException failure) {
            pending.cancel(true);
            Thread.currentThread().interrupt();
            throw new OidcException(OidcException.Reason.PROVIDER_UNAVAILABLE);
        } catch (ExecutionException | TimeoutException | CancellationException failure) {
            pending.cancel(true);
            throw new OidcException(OidcException.Reason.PROVIDER_UNAVAILABLE);
        } catch (java.io.IOException failure) {
            throw new OidcException(invalidBody);
        }
    }

    private static boolean unknownKid(String token, JWKSet keys) {
        try {
            String kid = SignedJWT.parse(token).getHeader().getKeyID();
            return kid != null && kid.length() <= 256 && keys.getKeyByKeyId(kid) == null;
        } catch (java.text.ParseException failure) {
            return false;
        }
    }

    private static boolean contains(JsonNode node, String field, String value) {
        JsonNode array = node.get(field);
        if (array == null || !array.isArray()) return false;
        for (JsonNode element : array) if (element.isTextual() && value.equals(element.textValue())) return true;
        return false;
    }

    private static String text(JsonNode node, String field, OidcException.Reason reason) {
        JsonNode value = node.get(field);
        if (value == null || !value.isTextual() || value.textValue().isBlank()) throw new OidcException(reason);
        return value.textValue();
    }

    private static String form(Map<String, String> values) {
        return values.entrySet().stream().map(entry -> encode(entry.getKey()) + "=" + encode(entry.getValue())).collect(Collectors.joining("&"));
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    @PreDestroy
    public void close() {
        http.close();
    }

    private record Discovery(URI authorizationEndpoint, URI tokenEndpoint, URI jwksUri, boolean responseIssuerRequired) {
    }

    private static final class Keys {
        private volatile JWKSet value;
        private Instant lastRefresh;

        private Keys(JWKSet value) {
            this.value = value;
        }
    }
}
