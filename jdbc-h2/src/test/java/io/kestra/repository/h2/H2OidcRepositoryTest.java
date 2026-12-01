package io.kestra.repository.h2;

import io.kestra.jdbc.repository.AbstractJdbcOidcRepositoryTest;
import io.micronaut.context.annotation.Property;

@Property(name = "kestra.server.identity.enabled", value = "true")
@Property(name = "kestra.server.identity.oidc.enabled", value = "true")
class H2OidcRepositoryTest extends AbstractJdbcOidcRepositoryTest {
}
