package io.kestra.webserver.services.identity;

import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.env.PropertySource;

import static org.assertj.core.api.Assertions.assertThat;

class OwnerBootstrapConfigurationTest {
    @ParameterizedTest
    @ValueSource(strings = {"BootstrapPassword1", "Aa1!$:#\"'\\${NOT_AN_ENV_VAR}", "Aa1 فارسی 😀"})
    void shouldBindTheActualDeploymentEnvironmentNamesWithoutInterpolatingThePassword(String password) {
        var source = PropertySource.of("owner-environment", Map.of(
            "KESTRA_OWNER_EMAIL", " Owner@Example.COM ", "KESTRA_OWNER_PASSWORD", password
        ), PropertySource.PropertyConvention.ENVIRONMENT_VARIABLE);
        try (var context = ApplicationContext.builder().enableDefaultPropertySources(false).propertySources(source).start()) {
            var configuration = context.getBean(OwnerBootstrapConfiguration.class);
            assertThat(configuration.isConfigured()).isTrue();
            assertThat(configuration.email()).isEqualTo(" Owner@Example.COM ");
            assertThat(configuration.password()).isEqualTo(password);
            assertThat(configuration.toString()).isEqualTo("OwnerBootstrapConfiguration[redacted]");
        }
    }

    @Test
    void shouldLeaveBootstrapUnconfiguredWithoutOwnerEnvironmentVariables() {
        try (var context = ApplicationContext.builder().enableDefaultPropertySources(false).start()) {
            var configuration = context.getBean(OwnerBootstrapConfiguration.class);
            assertThat(configuration.isConfigured()).isFalse();
        }
    }
}
