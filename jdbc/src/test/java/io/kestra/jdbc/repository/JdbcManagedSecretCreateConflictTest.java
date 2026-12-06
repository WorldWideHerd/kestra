package io.kestra.jdbc.repository;

import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;
import javax.sql.DataSource;

import io.kestra.core.secret.EncryptedSecret;
import io.kestra.core.secret.SecretMetadata;
import io.kestra.jdbc.JooqDSLContextWrapper;
import org.jooq.SQLDialect;
import org.jooq.exception.DataAccessException;
import org.jooq.exception.IntegrityConstraintViolationException;
import org.jooq.TransactionalCallable;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.MockConnection;
import org.jooq.tools.jdbc.MockResult;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

class JdbcManagedSecretCreateConflictTest {
    static Stream<Arguments> duplicates() {
        return Stream.of(Arguments.of(SQLDialect.H2, "23505", 23505), Arguments.of(SQLDialect.POSTGRES, "23505", 0),
            Arguments.of(SQLDialect.MYSQL, "23000", 1062));
    }

    static Stream<Arguments> otherFailures() {
        return Stream.of(Arguments.of(SQLDialect.H2, "23502", 23502), Arguments.of(SQLDialect.H2, "23503", 23503),
            Arguments.of(SQLDialect.H2, "23513", 23513), Arguments.of(SQLDialect.POSTGRES, "23502", 0), Arguments.of(SQLDialect.POSTGRES, "23503", 0),
            Arguments.of(SQLDialect.POSTGRES, "23514", 0), Arguments.of(SQLDialect.MYSQL, "23000", 1048), Arguments.of(SQLDialect.MYSQL, "23000", 1452),
            Arguments.of(SQLDialect.MYSQL, "23000", 3819), Arguments.of(SQLDialect.MYSQL, "HY000", 1062), Arguments.of(SQLDialect.MYSQL, "23000", 0),
            Arguments.of(SQLDialect.POSTGRES, "08006", 0), Arguments.of(SQLDialect.POSTGRES, "22001", 0), Arguments.of(SQLDialect.H2, "42000", 0));
    }

    @ParameterizedTest @MethodSource("duplicates")
    void shouldReturnConflictWithoutRereadingARowThatMayHaveBeenDeleted(SQLDialect dialect, String state, int code) throws Exception {
        var queries = new ArrayList<String>();
        var cause = new SQLException("Unique key conflict", state, code);
        try (var connection = connection(dialect, cause, queries)) {
            var repository = repository(dialect, connection);
            assertThat(repository.create(secret())).isFalse();
            assertThat(queries).hasSize(1).allSatisfy(sql -> assertThat(sql.toLowerCase(java.util.Locale.ROOT)).startsWith("insert into"));
        }
    }

    @ParameterizedTest @MethodSource("otherFailures")
    void shouldPropagateOtherStorageFailuresWithoutQueryingOrRetrying(SQLDialect dialect, String state, int code) throws Exception {
        var queries = new ArrayList<String>();
        var cause = new SQLException("Unrelated storage failure", state, code);
        try (var connection = connection(dialect, cause, queries)) {
            assertThatThrownBy(() -> repository(dialect, connection).create(secret())).isInstanceOf(DataAccessException.class).hasRootCause(cause);
            assertThat(queries).hasSize(1);
        }
    }

    @Test
    void shouldPreserveUnclassifiedIntegrityFailuresWithoutDependingOnTheirMessage() {
        var database = mock(JooqDSLContextWrapper.class);
        var failure = new IntegrityConstraintViolationException("Duplicate key 1062 is only a message, without a driver error code.");
        when(database.transactionResult(org.mockito.ArgumentMatchers.<TransactionalCallable<Object>>any())).thenThrow(failure);
        assertThatThrownBy(() -> new JdbcManagedSecretRepository(database).create(secret())).isSameAs(failure);
        verify(database, only()).transactionResult(org.mockito.ArgumentMatchers.<TransactionalCallable<Object>>any());
    }

    @ParameterizedTest @MethodSource("duplicates")
    void shouldRecognizeDriverErrorsThroughExceptionWrappers(SQLDialect dialect, String state, int code) {
        var database = mock(JooqDSLContextWrapper.class);
        var failure = new IntegrityConstraintViolationException("Wrapped database error", new RuntimeException(new SQLException("Unique key conflict", state, code)));
        when(database.transactionResult(org.mockito.ArgumentMatchers.<TransactionalCallable<Object>>any())).thenThrow(failure);
        assertThat(new JdbcManagedSecretRepository(database).create(secret())).isFalse();
        verify(database, only()).transactionResult(org.mockito.ArgumentMatchers.<TransactionalCallable<Object>>any());
    }

    private static MockConnection connection(SQLDialect dialect, SQLException failure, List<String> queries) {
        return new MockConnection(context -> {
            queries.add(context.sql());
            if (context.sql().toLowerCase(java.util.Locale.ROOT).startsWith("insert into")) throw failure;
            return new MockResult[]{new MockResult(0, DSL.using(dialect).newResult())};
        });
    }

    private static JdbcManagedSecretRepository repository(SQLDialect dialect, MockConnection connection) {
        return new JdbcManagedSecretRepository(new JooqDSLContextWrapper(DSL.using(connection, dialect), mock(DataSource.class)));
    }

    private static EncryptedSecret secret() {
        return new EncryptedSecret(new SecretMetadata("main", "company.team", "TOKEN", null, "v1", Instant.EPOCH, Instant.EPOCH), "test", "ciphertext");
    }
}
