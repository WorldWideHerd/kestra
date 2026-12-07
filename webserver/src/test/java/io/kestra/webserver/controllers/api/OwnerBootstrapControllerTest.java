package io.kestra.webserver.controllers.api;

import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import io.kestra.core.identity.IdentityRepository;
import io.kestra.core.identity.LocalRole;
import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.core.runners.RunContextSDKFactory;
import io.kestra.webserver.filter.TestAuthFilter;
import io.kestra.webserver.services.identity.IdentityRunContextSDKFactory;
import io.kestra.webserver.services.identity.IdentityService;

import io.micronaut.context.ApplicationContext;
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
@Property(name = "kestra.owner.email", value = " Owner@Bootstrap.Test ")
@Property(name = "kestra.owner.password", value = "BootstrapPassword1!$:#\"'\\")
@Property(name = "micronaut.security.csrf.enabled", value = "false")
@Property(name = "datasources.h2.url", value = "jdbc:h2:mem:owner_bootstrap;DB_CLOSE_DELAY=-1;TIME ZONE=UTC")
class OwnerBootstrapControllerTest {
    private static final String EMAIL = "owner@bootstrap.test";
    private static final String PASSWORD = "BootstrapPassword1!$:#\"'\\";

    @Inject @Client("/")
    ReactorHttpClient client;
    @Inject
    IdentityRepository repository;
    @Inject
    ApplicationContext context;
    @Inject
    RunContextSDKFactory sdkFactory;

    @BeforeEach
    void disableAutomaticAuth() {
        TestAuthFilter.ENABLED = false;
    }

    @AfterEach
    void restoreAutomaticAuth() {
        TestAuthFilter.ENABLED = true;
    }

    @Test
    void shouldPersistTheOwnerAtStartupBeforeTheFirstHttpRequest() {
        var owner = repository.findById(IdentityService.OWNER_ID).orElseThrow();
        assertThat(owner.email()).isEqualTo(EMAIL);
        assertThat(owner.owner()).isTrue();
        assertThat(owner.role()).isEqualTo(LocalRole.ADMIN);
        assertThat(owner.namespaces()).containsExactly("*");
        assertThat(sdkFactory).isInstanceOf(IdentityRunContextSDKFactory.class);
        var sdkAuthentication = sdkFactory.create(context, null).defaultAuthentication().orElseThrow();
        assertThat(sdkAuthentication.username()).contains(" Owner@Bootstrap.Test ");
        assertThat(sdkAuthentication.password()).contains(PASSWORD);
    }

    @Test
    void shouldTellTheUiToShowLoginOnEveryAnonymousConfigurationCheck() {
        for (int attempt = 0; attempt < 3; attempt++) {
            var config = client.toBlocking().retrieve(GET("/api/v1/configs/login"), MiscController.LoginConfiguration.class);
            assertThat(config.isBasicAuthInitialized()).isTrue();
        }
    }

    @Test
    void shouldSignInWithTheConfiguredCredentialsAndReturnTheOwnerIdentity() {
        var response = client.toBlocking().exchange(POST("/api/v1/login", Map.of("username", EMAIL, "password", PASSWORD)));
        assertThat(response.code()).isEqualTo(204);
        var cookie = response.getCookies().findCookie(IdentityService.SESSION_COOKIE).orElseThrow();
        var me = client.toBlocking().retrieve(GET("/api/v1/identity/me").cookie(cookie), IdentityController.ApiUser.class);
        assertThat(me.email()).isEqualTo(EMAIL);
        assertThat(me.owner()).isTrue();
        assertThatThrownBy(() -> client.toBlocking().exchange(POST("/api/v1/main/basicAuth",
            Map.of("username", "replacement@example.com", "password", "ReplacementPassword2")).cookie(cookie)))
            .isInstanceOfSatisfying(HttpClientResponseException.class, failure -> assertThat(failure.code()).isEqualTo(409));
    }

    @Test
    void shouldCloseAnonymousSetupAndRejectIncorrectOwnerCredentials() {
        assertThatThrownBy(() -> client.toBlocking().exchange(POST("/api/v1/main/basicAuth",
            Map.of("username", "attacker@example.com", "password", "AttackerPassword1"))))
            .isInstanceOfSatisfying(HttpClientResponseException.class, failure -> assertThat(failure.code()).isEqualTo(401));
        assertThatThrownBy(() -> client.toBlocking().exchange(POST("/api/v1/login",
            Map.of("username", EMAIL, "password", "WrongPassword1"))))
            .isInstanceOfSatisfying(HttpClientResponseException.class, failure -> assertThat(failure.code()).isEqualTo(401));
        assertThat(repository.findByEmail("attacker@example.com")).isEmpty();
    }
}
