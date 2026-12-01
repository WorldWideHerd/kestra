package io.kestra.webserver.services.identity.oidc;

import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.micronaut.context.annotation.ConfigurationProperties;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Introspected;
import io.micronaut.core.bind.annotation.Bindable;

@ConfigurationProperties("kestra.server.identity.oidc")
@Requires(property = "kestra.server.identity.oidc.enabled", value = "true")
@Requires(beans = io.kestra.webserver.services.identity.IdentityService.class)
public record OidcConfiguration(
    URI baseUrl,
    @Bindable(defaultValue = "false") boolean allowInsecureLocalhost,
    @Bindable(defaultValue = "PT5M") Duration flowTtl,
    @Bindable(defaultValue = "PT5S") Duration requestTimeout,
    @Bindable(defaultValue = "100") int maxStartsPerMinute,
    Map<String, Provider> providers
) {
    public OidcConfiguration {
        if (flowTtl == null || flowTtl.compareTo(Duration.ofSeconds(30)) < 0 || flowTtl.compareTo(Duration.ofMinutes(10)) > 0 ||
            requestTimeout == null || requestTimeout.compareTo(Duration.ofMillis(100)) < 0 || requestTimeout.compareTo(Duration.ofSeconds(30)) > 0) {
            throw new IllegalArgumentException("OIDC flow TTL must be 30 seconds to 10 minutes and request timeout 100 milliseconds to 30 seconds.");
        }
        validateUri(baseUrl, allowInsecureLocalhost);
        if (maxStartsPerMinute < 1 || maxStartsPerMinute > 10_000) throw new IllegalArgumentException("The OIDC start limit must be between one and 10000 requests per minute.");
        providers = providers == null ? Map.of() : Map.copyOf(providers);
        if (providers.isEmpty() || providers.size() > 16) throw new IllegalArgumentException("Configure between one and sixteen OIDC providers.");
        for (var entry : providers.entrySet()) {
            if (!entry.getKey().matches("[a-z0-9][a-z0-9_-]{0,31}")) throw new IllegalArgumentException("OIDC provider keys must use one to 32 lowercase letters, digits, underscores, or hyphens.");
            validateUri(entry.getValue().issuer(), allowInsecureLocalhost);
        }
    }

    public URI callbackUri(String providerId) {
        return URI.create(base() + "/api/v1/identity/oidc/" + providerId + "/callback");
    }

    public URI localUri(String path) {
        return URI.create(base() + path);
    }

    public URI uiUri(String path) {
        return localUri("/ui" + path);
    }

    public boolean secure() {
        return "https".equalsIgnoreCase(baseUrl.getScheme());
    }

    public void validateEndpoint(URI endpoint) {
        validateUri(endpoint, allowInsecureLocalhost);
    }

    public static String returnPath(String value) {
        if (value == null || value.isBlank()) return "/";
        try {
            URI uri = URI.create(value);
            String decoded = uri.toString().toLowerCase(java.util.Locale.ROOT);
            if (value.length() > 2048 || !value.startsWith("/") || value.startsWith("//") || value.indexOf('\\') >= 0 ||
                value.chars().anyMatch(c -> c < 32 || c == 127) || decoded.contains("%5c") || decoded.contains("%0a") || decoded.contains("%0d") || decoded.contains("%00") ||
                uri.isAbsolute() || uri.getRawAuthority() != null || !uri.normalize().equals(uri) || hasDotSegments(uri)) throw new IllegalArgumentException();
            return value;
        } catch (IllegalArgumentException failure) {
            throw new IllegalArgumentException("The sign-in return path must be a local application path.");
        }
    }

    private String base() {
        String value = baseUrl.toString();
        return value.endsWith("/") ? value.substring(0, value.length() - 1) : value;
    }

    private static void validateUri(URI uri, boolean allowLocal) {
        boolean localHttp = uri != null && uri.getHost() != null && allowLocal && "http".equalsIgnoreCase(uri.getScheme()) &&
            Set.of("localhost", "127.0.0.1", "::1", "[::1]").contains(uri.getHost());
        if (uri == null || (!"https".equalsIgnoreCase(uri.getScheme()) && !localHttp) || uri.getHost() == null ||
            uri.getUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null || !uri.normalize().equals(uri) || hasDotSegments(uri) || uri.toString().length() > 2048) {
            throw new IllegalArgumentException("OIDC URLs must be absolute HTTPS URLs without credentials, queries, fragments, or dot segments; explicit insecure localhost mode is only for local development.");
        }
    }

    private static boolean hasDotSegments(URI uri) {
        String path = uri.getPath();
        return path != null && java.util.Arrays.stream(path.split("/", -1)).anyMatch(segment -> ".".equals(segment) || "..".equals(segment));
    }

    public enum ClientAuthentication { CLIENT_SECRET_BASIC, CLIENT_SECRET_POST, NONE }

    @Introspected
    public record Provider(String label, URI issuer, String clientId, String clientSecret, ClientAuthentication clientAuthentication, List<String> scopes) {
        public Provider {
            if (label == null || label.isBlank() || label.length() > 80 || clientId == null || clientId.isBlank() || clientId.length() > 1024 ||
                clientSecret != null && clientSecret.length() > 4096) throw new IllegalArgumentException("Each OIDC provider requires a label and client ID of supported length.");
            clientAuthentication = clientAuthentication == null ? clientSecret == null || clientSecret.isBlank() ? ClientAuthentication.NONE : ClientAuthentication.CLIENT_SECRET_BASIC : clientAuthentication;
            if (ClientAuthentication.NONE != clientAuthentication && (clientSecret == null || clientSecret.isBlank()) ||
                ClientAuthentication.NONE == clientAuthentication && clientSecret != null && !clientSecret.isBlank()) throw new IllegalArgumentException("The OIDC client authentication method and secret do not match.");
            scopes = scopes == null ? List.of("openid") : List.copyOf(scopes);
            if (scopes.size() > 20 || !scopes.contains("openid") || scopes.stream().anyMatch(scope -> !scope.matches("[A-Za-z0-9:_.\\/-]{1,100}"))) {
                throw new IllegalArgumentException("OIDC scopes must include openid and contain at most twenty valid scope names.");
            }
        }

        @Override
        public String toString() {
            return "OidcProvider[label=%s, clientAuthentication=%s]".formatted(label, clientAuthentication);
        }
    }
}
