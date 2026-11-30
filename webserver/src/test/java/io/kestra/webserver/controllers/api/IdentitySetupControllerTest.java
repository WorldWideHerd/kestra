package io.kestra.webserver.controllers.api;

import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.webserver.filter.TestAuthFilter;
import io.kestra.webserver.services.identity.IdentityService;

import io.micronaut.context.annotation.Property;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.reactor.http.client.ReactorHttpClient;
import jakarta.inject.Inject;

import static io.micronaut.http.HttpRequest.GET;
import static io.micronaut.http.HttpRequest.POST;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@KestraTest(startWorker = false, startWorkerController = false)
@Property(name = "kestra.server.identity.enabled", value = "true")
@Property(name = "kestra.server.basic-auth.username", value = "")
@Property(name = "kestra.server.basic-auth.password", value = "")
@Property(name = "micronaut.security.csrf.enabled", value = "false")
@Property(name = "datasources.h2.url", value = "jdbc:h2:mem:identity_setup;DB_CLOSE_DELAY=-1;TIME ZONE=UTC")
class IdentitySetupControllerTest {
    @Inject
    @Client("/")
    ReactorHttpClient client;

    @BeforeEach
    void disableAutomaticAuth() {
        TestAuthFilter.ENABLED = false;
    }

    @AfterEach
    void restoreAutomaticAuth() {
        TestAuthFilter.ENABLED = true;
    }

    @Test
    void shouldCreateTheFirstOwnerThroughSetupAndThenClosePublicSetup() {
        var config = client.toBlocking().retrieve(GET("/api/v1/configs/login"), MiscController.LoginConfiguration.class);
        assertThat(config.isBasicAuthInitialized()).isFalse();
        var credentials = Map.of("username", "Owner@Example.com", "password", "OwnerPassword1");
        var setup = client.toBlocking().exchange(POST("/api/v1/main/basicAuth", credentials));
        assertThat(setup.getStatus().getCode()).isEqualTo(204);
        var cookie = setup.getCookies().findCookie(IdentityService.SESSION_COOKIE).orElseThrow();
        var me = client.toBlocking().retrieve(GET("/api/v1/identity/me").cookie(cookie), IdentityController.ApiUser.class);
        assertThat(me.owner()).isTrue();
        assertThat(me.email()).isEqualTo("owner@example.com");

        assertThatThrownBy(() -> client.toBlocking().exchange(POST("/api/v1/main/basicAuth", credentials)))
            .isInstanceOfSatisfying(HttpClientResponseException.class, error -> assertThat(error.getStatus().getCode()).isEqualTo(401));
        assertThatThrownBy(() -> client.toBlocking().exchange(POST("/api/v1/main/basicAuth", credentials).cookie(cookie)))
            .isInstanceOfSatisfying(HttpClientResponseException.class, error -> assertThat(error.getStatus().getCode()).isEqualTo(409));
    }
}
