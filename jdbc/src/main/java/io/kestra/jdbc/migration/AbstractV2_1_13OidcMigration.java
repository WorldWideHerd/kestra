package io.kestra.jdbc.migration;

public abstract class AbstractV2_1_13OidcMigration extends AbstractSQLMigrationScript {
    @Override
    public String scriptId() {
        return "2.1.13-oidc";
    }

    @Override
    public String description() {
        return "OIDC identity bindings and single-use login flows";
    }
}
