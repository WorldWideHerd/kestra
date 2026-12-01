package io.kestra.jdbc.migration;

public abstract class AbstractV2_1_12AuditMigration extends AbstractSQLMigrationScript {
    @Override
    public String scriptId() {
        return "2.1.12-audit";
    }

    @Override
    public String description() {
        return "Persistent audit events";
    }
}
