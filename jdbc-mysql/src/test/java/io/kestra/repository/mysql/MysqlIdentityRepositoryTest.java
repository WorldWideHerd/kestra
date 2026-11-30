package io.kestra.repository.mysql;

import io.kestra.jdbc.repository.AbstractJdbcIdentityRepositoryTest;
import io.micronaut.context.annotation.Property;

@Property(name = "kestra.server.identity.enabled", value = "true")
class MysqlIdentityRepositoryTest extends AbstractJdbcIdentityRepositoryTest {
}
