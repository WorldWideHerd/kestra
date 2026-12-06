package io.kestra.repository.postgres;

import io.kestra.jdbc.repository.AbstractJdbcManagedSecretRepositoryTest;
import io.micronaut.context.annotation.Property;

@Property(name = "kestra.secret.store.enabled", value = "true")
@Property(name = "kestra.secret.store.encryption.active-key", value = "test")
@Property(name = "kestra.secret.store.encryption.keys.test", value = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
class PostgresManagedSecretRepositoryTest extends AbstractJdbcManagedSecretRepositoryTest {
}
