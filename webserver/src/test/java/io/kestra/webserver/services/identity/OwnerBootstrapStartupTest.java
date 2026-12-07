package io.kestra.webserver.services.identity;

import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import io.kestra.core.identity.IdentityRepository;
import io.kestra.core.identity.LocalUser;
import io.kestra.webserver.configuration.CookiesConfiguration;
import io.kestra.webserver.services.BasicAuthService;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.ApplicationContextBuilder;
import io.micronaut.context.env.PropertySource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class OwnerBootstrapStartupTest {
    private static final String EMAIL = "startup@example.com";
    private static final String PASSWORD = "StartupPassword1";
    private final IdentityRepository repository = mock(IdentityRepository.class);
    private final BasicAuthService legacy = mock(BasicAuthService.class);
    private final AtomicReference<LocalUser> stored = new AtomicReference<>();

    @BeforeEach
    void setUp() {
        when(repository.findById(IdentityService.OWNER_ID)).thenAnswer(_ -> Optional.ofNullable(stored.get()));
        when(repository.create(any())).thenAnswer(call -> stored.compareAndSet(null, call.getArgument(0)));
    }

    @ParameterizedTest
    @ValueSource(strings = {"WEBSERVER", "STANDALONE"})
    void shouldCreateTheOwnerEagerlyFromEnvironmentVariables(String serverType) {
        try (var context = builder(serverType, Map.of("KESTRA_OWNER_EMAIL", EMAIL, "KESTRA_OWNER_PASSWORD", PASSWORD)).start()) {
            assertThat(stored.get()).isNotNull();
            assertThat(stored.get().email()).isEqualTo(EMAIL);
            assertThat(context.getBean(IdentityService.class).isInitialized()).isTrue();
            verifyNoInteractions(legacy);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"missing-email", "missing-password", "weak-password", "invalid-email", "empty"})
    void shouldAbortContextStartupWhenTheEnvironmentOwnerIsInvalid(String invalid) {
        Map<String, Object> values = switch (invalid) {
            case "missing-email" -> Map.of("KESTRA_OWNER_PASSWORD", PASSWORD);
            case "missing-password" -> Map.of("KESTRA_OWNER_EMAIL", EMAIL);
            case "weak-password" -> Map.of("KESTRA_OWNER_EMAIL", EMAIL, "KESTRA_OWNER_PASSWORD", "weak");
            case "invalid-email" -> Map.of("KESTRA_OWNER_EMAIL", "invalid", "KESTRA_OWNER_PASSWORD", PASSWORD);
            default -> Map.of("KESTRA_OWNER_EMAIL", "", "KESTRA_OWNER_PASSWORD", "");
        };
        try (var context = builder("STANDALONE", values).build()) {
            assertThatThrownBy(context::start).hasStackTraceContaining("Invalid owner bootstrap settings")
                .hasStackTraceContaining("KESTRA_OWNER_EMAIL").hasStackTraceContaining("KESTRA_OWNER_PASSWORD");
        }
        verify(repository, never()).create(any());
        verifyNoInteractions(legacy);
    }

    @Test
    void shouldKeepTheOwnerUnchangedWhenANewContextStartsWithDifferentEnvironmentCredentials() {
        var first = builder("STANDALONE", Map.of("KESTRA_OWNER_EMAIL", EMAIL, "KESTRA_OWNER_PASSWORD", PASSWORD));
        try (var ignored = first.start()) {
            assertThat(stored.get()).isNotNull();
        }
        LocalUser owner = stored.get();
        try (var restarted = builder("STANDALONE", Map.of("KESTRA_OWNER_EMAIL", "other@example.com", "KESTRA_OWNER_PASSWORD", "invalid")).start()) {
            assertThat(stored.get()).isSameAs(owner);
            assertThat(restarted.getBean(IdentityService.class).isInitialized()).isTrue();
        }
        verify(repository, times(1)).create(any());
    }

    @ParameterizedTest
    @ValueSource(strings = {"WORKER", "EXECUTOR", "SCHEDULER"})
    void shouldNotBootstrapAnOwnerOnNonWebserverProcesses(String serverType) {
        try (var context = builder(serverType, Map.of("KESTRA_OWNER_EMAIL", EMAIL, "KESTRA_OWNER_PASSWORD", PASSWORD)).start()) {
            assertThat(context.containsBean(IdentityService.class)).isFalse();
            verifyNoInteractions(repository, legacy);
        }
    }

    @Test
    void shouldNotBootstrapAnOwnerWhenIdentityIsDisabled() {
        try (var context = builder("STANDALONE", Map.of("KESTRA_OWNER_EMAIL", EMAIL, "KESTRA_OWNER_PASSWORD", PASSWORD))
            .properties(Map.of("kestra.server-type", "STANDALONE", "kestra.server.identity.enabled", false)).start()) {
            assertThat(context.containsBean(IdentityService.class)).isFalse();
            verifyNoInteractions(repository, legacy);
        }
    }

    private ApplicationContextBuilder builder(String serverType, Map<String, Object> environment) {
        Set<Class<?>> beans = Set.of(IdentityService.class, IdentityConfiguration.class, OwnerBootstrapConfiguration.class,
            CookiesConfiguration.class, IdentityRepository.class, BasicAuthService.class);
        return ApplicationContext.builder().enableDefaultPropertySources(false).eventsEnabled(false)
            .beansPredicate(bean -> beans.contains(bean.getBeanType()))
            .singletons(repository, legacy)
            .propertySources(PropertySource.of("owner-environment", environment, PropertySource.PropertyConvention.ENVIRONMENT_VARIABLE))
            .properties(Map.of("kestra.server-type", serverType, "kestra.server.identity.enabled", true));
    }
}
