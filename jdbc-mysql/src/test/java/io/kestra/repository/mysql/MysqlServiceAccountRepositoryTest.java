package io.kestra.repository.mysql;

import io.kestra.jdbc.repository.AbstractJdbcServiceAccountRepositoryTest;
import io.micronaut.context.annotation.Property;

@Property(name = "kestra.server.identity.enabled", value = "true")
class MysqlServiceAccountRepositoryTest extends AbstractJdbcServiceAccountRepositoryTest {
}
