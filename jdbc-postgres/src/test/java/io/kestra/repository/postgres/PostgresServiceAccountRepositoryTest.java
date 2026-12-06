package io.kestra.repository.postgres;

import io.kestra.jdbc.repository.AbstractJdbcServiceAccountRepositoryTest;
import io.micronaut.context.annotation.Property;

@Property(name = "kestra.server.identity.enabled", value = "true")
class PostgresServiceAccountRepositoryTest extends AbstractJdbcServiceAccountRepositoryTest {
}
