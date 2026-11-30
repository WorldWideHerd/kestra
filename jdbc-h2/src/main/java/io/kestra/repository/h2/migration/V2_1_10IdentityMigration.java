package io.kestra.repository.h2.migration;

import java.util.List;
import javax.sql.DataSource;

import io.kestra.jdbc.migration.AbstractV2_1_10IdentityMigration;
import io.micronaut.context.annotation.Requires;
import jakarta.inject.Singleton;

@Singleton
@Requires(property = "kestra.repository.type", pattern = "h2|memory")
public class V2_1_10IdentityMigration extends AbstractV2_1_10IdentityMigration {
    private final DataSource dataSource;

    public V2_1_10IdentityMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    protected DataSource dataSource() {
        return dataSource;
    }

    @Override
    public List<String> sqlResources() {
        return List.of("/migrations/2.1.10-identity-h2.sql");
    }
}
