CREATE TABLE `identity_external_identities` (
    `id` VARCHAR(64) PRIMARY KEY,
    `issuer` VARCHAR(2048) NOT NULL,
    `subject` VARCHAR(255) NOT NULL,
    `provider_id` VARCHAR(32) NOT NULL,
    `user_id` VARCHAR(128) NOT NULL,
    `created_at` BIGINT NOT NULL,
    UNIQUE (`user_id`, `provider_id`),
    FOREIGN KEY (`user_id`) REFERENCES `identity_users` (`id`) ON DELETE CASCADE
) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;
CREATE INDEX `identity_external_user` ON `identity_external_identities` (`user_id`, `created_at`, `id`);
CREATE TABLE `identity_oidc_flows` (
    `state_hash` VARCHAR(64) PRIMARY KEY,
    `browser_hash` VARCHAR(64) NOT NULL,
    `provider_id` VARCHAR(32) NOT NULL,
    `nonce` VARCHAR(64) NOT NULL,
    `verifier` VARCHAR(128) NOT NULL,
    `expires_at` BIGINT NOT NULL,
    `mode` VARCHAR(16) NOT NULL,
    `user_id` VARCHAR(128),
    `auth_version` VARCHAR(128),
    `session_hash` VARCHAR(64),
    `configuration_hash` VARCHAR(64) NOT NULL,
    `return_path` VARCHAR(2048) NOT NULL
) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;
CREATE INDEX `identity_oidc_flow_expiry` ON `identity_oidc_flows` (`expires_at`);
