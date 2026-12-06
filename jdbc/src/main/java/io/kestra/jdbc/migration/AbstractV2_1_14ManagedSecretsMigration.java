package io.kestra.jdbc.migration;

public abstract class AbstractV2_1_14ManagedSecretsMigration extends AbstractSQLMigrationScript {
    @Override
    public String scriptId() {
        return "2.1.14-managed-secrets";
    }

    @Override
    public String description() {
        return "Encrypted managed namespace secrets";
    }
}
