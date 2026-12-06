package io.kestra.jdbc.migration;

public abstract class AbstractV2_1_15ServiceAccountsMigration extends AbstractSQLMigrationScript {
    @Override
    public String scriptId() { return "2.1.15-service-accounts"; }

    @Override
    public String description() { return "Service accounts and scoped API tokens"; }
}
