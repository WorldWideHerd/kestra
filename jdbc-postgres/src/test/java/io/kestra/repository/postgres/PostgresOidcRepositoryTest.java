package io.kestra.repository.postgres;

import io.kestra.jdbc.repository.AbstractJdbcOidcRepositoryTest;
import io.micronaut.context.annotation.Property;

@Property(name = "kestra.server.identity.enabled", value = "true")
@Property(name = "kestra.server.identity.oidc.enabled", value = "true")
class PostgresOidcRepositoryTest extends AbstractJdbcOidcRepositoryTest {
}
