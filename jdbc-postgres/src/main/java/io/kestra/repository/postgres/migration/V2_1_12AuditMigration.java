package io.kestra.repository.postgres.migration;

import java.util.List;
import javax.sql.DataSource;

import io.kestra.jdbc.migration.AbstractV2_1_12AuditMigration;
import io.micronaut.context.annotation.Requires;
import jakarta.inject.Singleton;

@Singleton
@Requires(property = "kestra.repository.type", pattern = "postgres")
public class V2_1_12AuditMigration extends AbstractV2_1_12AuditMigration {
    private final DataSource dataSource;

    public V2_1_12AuditMigration(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    protected DataSource dataSource() {
        return dataSource;
    }

    @Override
    public List<String> sqlResources() {
        return List.of("/migrations/2.1.12-audit-postgres.sql");
    }
}
