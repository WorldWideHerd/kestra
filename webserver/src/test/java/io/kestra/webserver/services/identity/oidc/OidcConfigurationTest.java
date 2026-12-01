package io.kestra.webserver.services.identity.oidc;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OidcConfigurationTest {
    private static final URI BASE = URI.create("https://kestra.example/prefix");
    private static final URI ISSUER = URI.create("https://idp.example/realm");

    @ParameterizedTest
    @ValueSource(strings = {"http://idp.example", "http://127.0.0.1", "ftp://idp.example", "//idp.example", "/relative", "https://user:password@idp.example", "https://idp.example?secret=1", "https://idp.example#fragment", "https://idp.example/a/../realm", "https://idp.example/a/%2e%2e/realm"})
    void shouldRejectInsecureOrAmbiguousProviderUrls(String issuer) {
        assertThatThrownBy(() -> configuration(BASE, false, URI.create(issuer))).isInstanceOf(IllegalArgumentException.class)
            .hasMessageNotContaining("password@").hasMessageNotContaining("secret=1");
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://localhost:9000/realm", "http://127.0.0.1:9000/realm", "http://[::1]:9000/realm"})
    void shouldAllowOnlyExplicitLoopbackDevelopmentHttp(String issuer) {
        assertThatCode(() -> configuration(URI.create("http://localhost:8080/prefix"), true, URI.create(issuer))).doesNotThrowAnyException();
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://localhost.evil.example", "http://127.0.0.1.evil.example", "http://127.1", "http://2130706433", "http://10.0.0.1", "http://idp.example"})
    void shouldNotBroadenTheDevelopmentExceptionToOtherHosts(String issuer) {
        assertThatThrownBy(() -> configuration(BASE, true, URI.create(issuer))).isInstanceOf(IllegalArgumentException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://kestra.example", "https://user:password@kestra.example", "https://kestra.example?from=evil", "https://kestra.example#fragment", "/relative"})
    void shouldRequireAnExplicitTrustedApplicationBaseUrl(String base) {
        assertThatThrownBy(() -> configuration(URI.create(base), false, ISSUER)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void shouldPreserveTheConfiguredContextPathAndNeverUseRequestHeadersForRedirects() {
        var config = configuration(URI.create("https://kestra.example/prefix/"), false, ISSUER);
        assertThat(config.callbackUri("company")).isEqualTo(URI.create("https://kestra.example/prefix/api/v1/identity/oidc/company/callback"));
        assertThat(config.localUri("/main/flows?label=value#tab")).isEqualTo(URI.create("https://kestra.example/prefix/main/flows?label=value#tab"));
        assertThat(config.uiUri("/main/flows?label=value#tab")).isEqualTo(URI.create("https://kestra.example/prefix/ui/main/flows?label=value#tab"));
        assertThat(config.uiUri("/")).isEqualTo(URI.create("https://kestra.example/prefix/ui/"));
        assertThat(config.secure()).isTrue();
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", " ", "/", "/main/flows", "/main/flows?x=1&from=https%3A%2F%2Fexample.com#tab", "/main/flows/%E2%9C%93"})
    void shouldAcceptLocalApplicationReturnPaths(String path) {
        assertThat(OidcConfiguration.returnPath(path)).isEqualTo(path == null || path.isBlank() ? "/" : path);
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://evil.example", "//evil.example", "///evil.example", "javascript:alert(1)", "data:text/html,hi", "relative", "/\\evil.example", "/%5cevil.example", "/%0d%0aLocation:evil", "/%00", "/a/../evil", "/a/%2e%2e/evil", "/%2E/evil", "/a/%2e./evil", "/bad\npath", "/bad\u007fpath"})
    void shouldRejectOpenRedirectAndHeaderInjectionInputs(String path) {
        assertThatThrownBy(() -> OidcConfiguration.returnPath(path)).isInstanceOf(IllegalArgumentException.class)
            .hasMessageNotContaining(path);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "UPPER", "../idp", "idp/other", "idp.company", "a b", "a+b"})
    void shouldRejectUnsafeProviderKeys(String key) {
        assertThatThrownBy(() -> new OidcConfiguration(BASE, false, Duration.ofMinutes(5), Duration.ofSeconds(5), 100, Map.of(key, provider())))
            .isInstanceOf(IllegalArgumentException.class);
    }

    @ParameterizedTest
    @MethodSource("invalidProvider")
    void shouldValidateCredentialsAndScopesWithoutIncludingSecrets(String label, String id, String secret, OidcConfiguration.ClientAuthentication authentication, List<String> scopes) {
        assertThatThrownBy(() -> new OidcConfiguration.Provider(label, ISSUER, id, secret, authentication, scopes))
            .isInstanceOf(IllegalArgumentException.class).hasMessageNotContaining("SecretClientValue1");
    }

    static Stream<Arguments> invalidProvider() {
        var result = new ArrayList<Arguments>();
        result.add(Arguments.of(null, "client", null, null, null));
        result.add(Arguments.of(" ", "client", null, null, null));
        result.add(Arguments.of("x".repeat(81), "client", null, null, null));
        result.add(Arguments.of("Company", "", null, null, null));
        result.add(Arguments.of("Company", "x".repeat(1025), null, null, null));
        result.add(Arguments.of("Company", "client", "x".repeat(4097), null, null));
        result.add(Arguments.of("Company", "client", null, OidcConfiguration.ClientAuthentication.CLIENT_SECRET_BASIC, null));
        result.add(Arguments.of("Company", "client", "", OidcConfiguration.ClientAuthentication.CLIENT_SECRET_POST, null));
        result.add(Arguments.of("Company", "client", "SecretClientValue1", OidcConfiguration.ClientAuthentication.NONE, null));
        for (List<String> scopes : List.of(List.of("profile"), List.of("openid", "bad scope"), List.of("openid", "bad&scope"), java.util.Collections.nCopies(21, "openid"))) {
            result.add(Arguments.of("Company", "client", "SecretClientValue1", null, scopes));
        }
        return result.stream();
    }

    @ParameterizedTest
    @ValueSource(longs = {29, 601})
    void shouldRejectUnsafeFlowLifetimes(long seconds) {
        assertThatThrownBy(() -> new OidcConfiguration(BASE, false, Duration.ofSeconds(seconds), Duration.ofSeconds(5), 100, Map.of("company", provider())))
            .isInstanceOf(IllegalArgumentException.class);
    }

    @ParameterizedTest
    @ValueSource(longs = {99, 30001})
    void shouldBoundProviderRequestDeadlines(long millis) {
        assertThatThrownBy(() -> new OidcConfiguration(BASE, false, Duration.ofMinutes(5), Duration.ofMillis(millis), 100, Map.of("company", provider())))
            .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void shouldKeepSecretsOutOfConfigurationStringsAndFreezeProviderCollections() {
        var provider = provider();
        assertThat(provider.toString()).doesNotContain("SecretClientValue1");
        var providers = new java.util.HashMap<>(Map.of("company", provider));
        var configuration = new OidcConfiguration(BASE, false, Duration.ofSeconds(30), Duration.ofMillis(100), 1, providers);
        providers.clear();
        assertThat(configuration.providers()).containsKey("company");
        assertThat(provider.scopes()).containsExactly("openid");
    }

    private static OidcConfiguration configuration(URI base, boolean allowLocal, URI issuer) {
        return new OidcConfiguration(base, allowLocal, Duration.ofMinutes(5), Duration.ofSeconds(5), 100,
            Map.of("company", new OidcConfiguration.Provider("Company", issuer, "client", "SecretClientValue1", null, null)));
    }

    private static OidcConfiguration.Provider provider() {
        return new OidcConfiguration.Provider("Company", ISSUER, "client", "SecretClientValue1", null, null);
    }
}
