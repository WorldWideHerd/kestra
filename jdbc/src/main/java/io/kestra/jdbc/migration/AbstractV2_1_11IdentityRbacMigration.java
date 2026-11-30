package io.kestra.jdbc.migration;

public abstract class AbstractV2_1_11IdentityRbacMigration extends AbstractSQLMigrationScript {
    @Override
    public String scriptId() {
        return "2.1.11-identity-rbac";
    }

    @Override
    public String description() {
        return "Local identity roles and namespace grants";
    }
}
