package io.kestra.webserver.controllers.api;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.kestra.core.identity.*;
import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.core.utils.Hashing;
import io.kestra.core.utils.IdUtils;
import io.kestra.webserver.filter.TestAuthFilter;
import io.kestra.webserver.services.identity.IdentityService;
import io.kestra.webserver.services.identity.ServiceAccountService;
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
@Property(name = "micronaut.security.csrf.enabled", value = "true")
class ServiceAccountCsrfTest {
    @Inject @Client("/") ReactorHttpClient client;
    @Inject IdentityRepository users;
    @Inject IdentityService identity;
    @Inject ServiceAccountService service;
    @Inject CsrfConfiguration csrf;
    @Inject CsrfTokenGenerator<HttpRequest<?>> generator;

    @AfterEach void restoreAuth() {TestAuthFilter.ENABLED = true;}

    @ParameterizedTest @CsvSource({"create,201", "update,200", "delete,204", "issue,201", "rotate,201", "revoke,204"})
    void shouldRequireCsrfForEveryCookieAuthenticatedCredentialMutation(String operation, int expected) {
        TestAuthFilter.ENABLED = false;
        identity.isInitialized();
        var administrator = users.findById(IdentityService.OWNER_ID).orElseThrow();
        var account = service.create(administrator, "CI", null, LocalRole.EDITOR, List.of("company"));
        var token = service.issue(administrator, account.id(), "Token", Set.of(ApiTokenScope.READ), List.of("company"), Instant.now().plusSeconds(3600), null);
        String session = Hashing.sha256Hex(IdUtils.create()).substring(0, 43);
        users.createSession(new LocalSession(Hashing.sha256Hex(session), administrator.id(), administrator.authVersion(), Instant.now().plusSeconds(3600)));
        for (String credential : List.of("missing", "invalid", "valid")) {
            var request = request(operation, account, token.metadata().id()).cookie(Cookie.of(IdentityService.SESSION_COOKIE, session));
            String valid = generator.generateCsrfToken(GET("/api/v1/configs"));
            if (!credential.equals("missing")) request.cookie(Cookie.of(csrf.getCookieName(), valid)).header("X-CSRF-TOKEN", credential.equals("valid") ? valid : "invalid");
            if (credential.equals("valid")) assertThat(client.toBlocking().exchange(request).code()).isEqualTo(expected);
            else assertThatThrownBy(() -> client.toBlocking().exchange(request)).isInstanceOfSatisfying(HttpClientResponseException.class,
                failure -> assertThat(failure.code()).isEqualTo(403));
        }
    }

    private MutableHttpRequest<?> request(String operation, LocalServiceAccount account, String tokenId) {
        String base = "/api/v1/identity/service-accounts";
        String path = base + "/" + account.id();
        var input = new ServiceAccountController.CreateToken("New", Set.of(ApiTokenScope.READ), List.of("company"), Instant.now().plusSeconds(3600));
        return switch (operation) {
            case "create" -> POST(base, new ServiceAccountController.CreateAccount("New", null, LocalRole.VIEWER, List.of()));
            case "update" -> PUT(path, new ServiceAccountController.UpdateAccount(account.version(), "Changed", null, false, LocalRole.EDITOR, List.of("company")));
            case "delete" -> DELETE(path + "?version=" + account.version());
            case "issue" -> POST(path + "/api-tokens", input);
            case "rotate" -> POST(path + "/api-tokens/" + tokenId + "/rotate", input);
            default -> DELETE(path + "/api-tokens/" + tokenId);
        };
    }
}
