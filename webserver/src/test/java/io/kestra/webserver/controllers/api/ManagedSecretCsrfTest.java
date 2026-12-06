package io.kestra.webserver.controllers.api;

import java.time.Instant;
import java.util.Map;
import io.kestra.core.identity.*;
import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.core.secret.*;
import io.kestra.core.utils.Hashing;
import io.kestra.core.utils.IdUtils;
import io.kestra.webserver.filter.TestAuthFilter;
import io.kestra.webserver.services.identity.IdentityService;
import io.micronaut.context.annotation.Property;
import io.micronaut.http.*;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.reactor.http.client.ReactorHttpClient;
import io.micronaut.security.csrf.CsrfConfiguration;
import io.micronaut.security.csrf.generator.CsrfTokenGenerator;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static io.micronaut.http.HttpRequest.*;
import static org.assertj.core.api.Assertions.*;

@KestraTest(startWorker = false, startWorkerController = false)
@Property(name = "kestra.server.identity.enabled", value = "true")
@Property(name = "kestra.secret.store.enabled", value = "true")
@Property(name = "kestra.secret.store.encryption.active-key", value = "test")
@Property(name = "kestra.secret.store.encryption.keys.test", value = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
@Property(name = "micronaut.security.csrf.enabled", value = "true")
class ManagedSecretCsrfTest {
    @Inject @Client("/") ReactorHttpClient client;
    @Inject IdentityRepository users;
    @Inject IdentityService identity;
    @Inject ManagedSecretRepository repository;
    @Inject ManagedSecretCipher cipher;
    @Inject CsrfConfiguration csrf;
    @Inject CsrfTokenGenerator<HttpRequest<?>> generator;

    @AfterEach void restoreAuth() { TestAuthFilter.ENABLED = true; }

    @ParameterizedTest @CsvSource({"create,201", "replace,200", "patch,200", "delete,204", "rotate,200"})
    void shouldRequireValidCsrfForEveryCookieAuthenticatedMutation(String method, int expected) {
        TestAuthFilter.ENABLED = false;
        identity.isInitialized();
        var owner = users.findById(IdentityService.OWNER_ID).orElseThrow();
        String session = Hashing.sha256Hex(IdUtils.create()).substring(0, 43);
        users.createSession(new LocalSession(Hashing.sha256Hex(session), owner.id(), owner.authVersion(), Instant.now().plusSeconds(3600)));
        String namespace = "csrf.t" + IdUtils.create().toLowerCase();
        repository.create(cipher.encrypt(new SecretMetadata("main", namespace, "TOKEN", null, "v1", Instant.EPOCH, Instant.EPOCH), "private"));
        for (String token : new String[]{"missing", "invalid", "valid"}) {
            var request = request(method, namespace).cookie(Cookie.of(IdentityService.SESSION_COOKIE, session));
            String valid = generator.generateCsrfToken(GET("/api/v1/configs"));
            if (!token.equals("missing")) request.cookie(Cookie.of(csrf.getCookieName(), valid)).header("X-CSRF-TOKEN", token.equals("valid") ? valid : "invalid");
            if (token.equals("valid")) assertThat(client.toBlocking().exchange(request).code()).isEqualTo(expected);
            else assertThatThrownBy(() -> client.toBlocking().exchange(request)).isInstanceOfSatisfying(HttpClientResponseException.class,
                failure -> assertThat(failure.code()).isEqualTo(403));
        }
    }

    private static MutableHttpRequest<?> request(String method, String namespace) {
        String base = "/api/v1/main/namespaces/" + namespace + "/secrets";
        return switch (method) {
            case "create" -> POST(base, Map.of("key", "NEW", "value", "private"));
            case "replace" -> PUT(base + "/TOKEN", Map.of("version", "v1", "value", "private"));
            case "patch" -> PATCH(base + "/TOKEN", Map.of("version", "v1", "description", "public"));
            case "delete" -> DELETE(base + "/TOKEN?version=v1");
            default -> POST("/api/v1/main/secrets/rotate", Map.of());
        };
    }
}
