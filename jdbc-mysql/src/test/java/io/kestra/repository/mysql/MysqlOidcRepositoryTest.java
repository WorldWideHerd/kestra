package io.kestra.repository.mysql;

import io.kestra.jdbc.repository.AbstractJdbcOidcRepositoryTest;
import io.micronaut.context.annotation.Property;

@Property(name = "kestra.server.identity.enabled", value = "true")
@Property(name = "kestra.server.identity.oidc.enabled", value = "true")
class MysqlOidcRepositoryTest extends AbstractJdbcOidcRepositoryTest {
}
