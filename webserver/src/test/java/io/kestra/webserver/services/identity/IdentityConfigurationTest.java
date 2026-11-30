package io.kestra.webserver.services.identity;

import java.time.Duration;
import java.util.stream.Stream;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullSource;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class IdentityConfigurationTest {
    @ParameterizedTest
    @NullSource
    @MethodSource("invalidLifetimes")
    void shouldRejectSessionLifetimesOutsideTheSecurityBounds(Duration lifetime) {
        assertThatThrownBy(() -> new IdentityConfiguration(true, lifetime)).isInstanceOf(IllegalArgumentException.class);
    }

    @ParameterizedTest
    @MethodSource("validLifetimes")
    void shouldAcceptTheSupportedSessionLifetimeBoundaries(Duration lifetime) {
        assertThatCode(() -> new IdentityConfiguration(true, lifetime)).doesNotThrowAnyException();
    }

    private static Stream<Duration> invalidLifetimes() {
        return Stream.of(Duration.ofSeconds(-1), Duration.ZERO, Duration.ofSeconds(59), Duration.ofDays(7).plusSeconds(1));
    }

    private static Stream<Duration> validLifetimes() {
        return Stream.of(Duration.ofMinutes(1), Duration.ofHours(8), Duration.ofDays(7));
    }
}
