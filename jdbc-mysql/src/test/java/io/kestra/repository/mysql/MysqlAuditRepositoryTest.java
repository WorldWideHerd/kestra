package io.kestra.repository.mysql;

import io.kestra.jdbc.repository.AbstractJdbcAuditRepositoryTest;
import io.micronaut.context.annotation.Property;

@Property(name = "kestra.server.identity.enabled", value = "true")
class MysqlAuditRepositoryTest extends AbstractJdbcAuditRepositoryTest {
}
