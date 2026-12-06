CREATE TABLE "identity_service_accounts" (
    "id" VARCHAR(100) PRIMARY KEY,
    "name" VARCHAR(256) NOT NULL,
    "description" VARCHAR(2048),
    "role" VARCHAR(16) NOT NULL CHECK ("role" IN ('EDITOR', 'VIEWER')),
    "namespaces" TEXT NOT NULL,
    "disabled" BOOLEAN NOT NULL,
    "auth_version" VARCHAR(64) NOT NULL,
    "created_at" BIGINT NOT NULL,
    "updated_at" BIGINT NOT NULL
);
CREATE TABLE "identity_api_tokens" (
    "id" VARCHAR(100) PRIMARY KEY,
    "account_id" VARCHAR(100) NOT NULL,
    "name" VARCHAR(256) NOT NULL,
    "token_hash" VARCHAR(64) NOT NULL UNIQUE,
    "auth_version" VARCHAR(64) NOT NULL,
    "scopes" TEXT NOT NULL,
    "namespaces" TEXT NOT NULL,
    "created_at" BIGINT NOT NULL,
    "expires_at" BIGINT NOT NULL,
    "revoked_at" BIGINT,
    FOREIGN KEY ("account_id") REFERENCES "identity_service_accounts"("id") ON DELETE CASCADE
);
CREATE INDEX "identity_api_tokens_account" ON "identity_api_tokens" ("account_id", "created_at", "id");
ALTER TABLE "audit_logs" ADD COLUMN "credential_id" VARCHAR(100);
