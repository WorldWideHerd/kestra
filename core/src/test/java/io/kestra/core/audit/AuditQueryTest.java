package io.kestra.core.audit;

import java.time.Instant;
import java.util.stream.Stream;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AuditQueryTest {
    @ParameterizedTest
    @MethodSource("validRanges")
    void acceptsOpenEndedAndHalfOpenRanges(Instant from, Instant to) {
        assertThatCode(() -> query(from, to)).doesNotThrowAnyException();
    }

    @ParameterizedTest
    @MethodSource("invalidRanges")
    void rejectsReversedEqualAndOverflowingRanges(Instant from, Instant to) {
        assertThatThrownBy(() -> query(from, to)).isInstanceOf(IllegalArgumentException.class);
    }

    static Stream<Arguments> validRanges() {
        return Stream.of(Arguments.of(null, null), Arguments.of(Instant.EPOCH, null), Arguments.of(null, Instant.EPOCH),
            Arguments.of(Instant.EPOCH, Instant.EPOCH.plusMillis(1)), Arguments.of(Instant.ofEpochMilli(Long.MIN_VALUE), Instant.ofEpochMilli(Long.MAX_VALUE)));
    }

    static Stream<Arguments> invalidRanges() {
        return Stream.of(Arguments.of(Instant.EPOCH, Instant.EPOCH), Arguments.of(Instant.EPOCH.plusMillis(1), Instant.EPOCH),
            Arguments.of(Instant.MIN, null), Arguments.of(null, Instant.MAX), Arguments.of(Instant.MAX, null), Arguments.of(null, Instant.MIN));
    }

    private static AuditQuery query(Instant from, Instant to) {
        return new AuditQuery(from, to, null, null, null, null, null, null, null);
    }
}
