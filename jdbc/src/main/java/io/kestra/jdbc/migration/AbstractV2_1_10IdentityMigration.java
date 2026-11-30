package io.kestra.jdbc.migration;

public abstract class AbstractV2_1_10IdentityMigration extends AbstractSQLMigrationScript {
    @Override
    public String scriptId() {
        return "2.1.10-identity";
    }

    @Override
    public String description() {
        return "Local identity accounts and revocable sessions";
    }
}
