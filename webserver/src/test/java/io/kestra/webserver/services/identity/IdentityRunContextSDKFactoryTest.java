package io.kestra.webserver.services.identity;

import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;

import io.micronaut.context.ApplicationContext;
import io.kestra.core.runners.RunContextSDKFactory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class IdentityRunContextSDKFactoryTest {
    private static final String EMAIL = "owner@example.com";
    private static final String PASSWORD = "OwnerPassword1!${NOT_A_VARIABLE}";
    private final IdentityRunContextSDKFactory factory = new IdentityRunContextSDKFactory(new OwnerBootstrapConfiguration(EMAIL, PASSWORD));

    @Test
    void shouldPreserveTheBootstrapOwnerAsDefaultTaskSdkAuthenticationWithoutLegacyAliases() {
        try (var context = ApplicationContext.builder().enableDefaultPropertySources(false).start()) {
            var authentication = factory.create(context, null).defaultAuthentication().orElseThrow();
            assertThat(authentication.username()).contains(EMAIL);
            assertThat(authentication.password()).contains(PASSWORD);
            assertThat(authentication.apiToken()).isEmpty();
            assertThat(authentication.url()).isEmpty();
        }
    }

    @Test
    void shouldKeepExplicitSdkApiTokensAheadOfOwnerCredentials() {
        try (var context = context(Map.of("api-token", "scoped-token"))) {
            var authentication = factory.create(context, null).defaultAuthentication().orElseThrow();
            assertThat(authentication.apiToken()).contains("scoped-token");
            assertThat(authentication.username()).isEmpty();
            assertThat(authentication.password()).isEmpty();
        }
    }

    @Test
    void shouldKeepExplicitSdkCredentialsAheadOfOwnerCredentials() {
        try (var context = context(Map.of("username", "service@example.com", "password", "ServicePassword2"))) {
            var authentication = factory.create(context, null).defaultAuthentication().orElseThrow();
            assertThat(authentication.username()).contains("service@example.com");
            assertThat(authentication.password()).contains("ServicePassword2");
        }
    }

    @Test
    void shouldNotSendOwnerCredentialsToAnExplicitUnauthenticatedSdkUrl() {
        try (var context = context(Map.of("url", "https://another-kestra.example.com"))) {
            var authentication = factory.create(context, null).defaultAuthentication().orElseThrow();
            assertThat(authentication.url()).contains("https://another-kestra.example.com");
            assertThat(authentication.username()).isEmpty();
            assertThat(authentication.password()).isEmpty();
        }
    }

    @Test
    void shouldRejectIncompleteExplicitSdkCredentialsInsteadOfReplacingThemWithTheOwner() {
        try (var context = context(Map.of("username", "service@example.com"))) {
            assertThatThrownBy(() -> factory.create(context, null)).isInstanceOf(IllegalArgumentException.class);
        }
    }

    @ParameterizedTest
    @CsvSource({"STANDALONE,true,false,true", "WEBSERVER,true,false,true", "WORKER,true,false,false",
        "EXECUTOR,true,false,false", "SCHEDULER,true,false,false", "STANDALONE,false,false,false", "STANDALONE,true,true,false"})
    void shouldReplaceOnlyTheLocalIdentityWebserverSdkFactory(String serverType, boolean identity, boolean enterpriseSecurity, boolean replaced) {
        Set<Class<?>> beans = Set.of(RunContextSDKFactory.class, IdentityRunContextSDKFactory.class, OwnerBootstrapConfiguration.class);
        try (var context = ApplicationContext.builder().enableDefaultPropertySources(false).eventsEnabled(false)
            .beansPredicate(bean -> beans.contains(bean.getBeanType()))
            .properties(Map.of("kestra.server-type", serverType, "kestra.server.identity.enabled", identity,
                "micronaut.security.enabled", enterpriseSecurity)).start()) {
            assertThat(context.getBean(RunContextSDKFactory.class) instanceof IdentityRunContextSDKFactory).isEqualTo(replaced);
        }
    }

    @ParameterizedTest
    @MethodSource("missingCredentials")
    void shouldNotInventSdkAuthenticationWithoutCompleteBootstrapCredentials(String email, String password) {
        try (var context = ApplicationContext.builder().enableDefaultPropertySources(false).start()) {
            var incomplete = new IdentityRunContextSDKFactory(new OwnerBootstrapConfiguration(email, password));
            assertThat(incomplete.create(context, null).defaultAuthentication()).isEmpty();
        }
    }

    private static Stream<Arguments> missingCredentials() {
        return Stream.of(Arguments.of(null, null), Arguments.of(EMAIL, null), Arguments.of(null, PASSWORD),
            Arguments.of(" ", PASSWORD), Arguments.of(EMAIL, ""));
    }

    private static ApplicationContext context(Map<String, Object> authentication) {
        return ApplicationContext.builder().enableDefaultPropertySources(false)
            .properties(Map.of("kestra.tasks.sdk.authentication", authentication)).start();
    }
}
