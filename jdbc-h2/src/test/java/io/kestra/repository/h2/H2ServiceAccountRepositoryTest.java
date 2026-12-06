package io.kestra.repository.h2;

import io.kestra.jdbc.repository.AbstractJdbcServiceAccountRepositoryTest;
import io.micronaut.context.annotation.Property;

@Property(name = "kestra.server.identity.enabled", value = "true")
class H2ServiceAccountRepositoryTest extends AbstractJdbcServiceAccountRepositoryTest {
}
