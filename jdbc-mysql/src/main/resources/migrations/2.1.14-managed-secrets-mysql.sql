CREATE TABLE `managed_secrets` (
    `id` VARCHAR(64) PRIMARY KEY,
    `tenant_id` VARCHAR(100),
    `namespace` VARCHAR(150) NOT NULL,
    `key` VARCHAR(256) NOT NULL,
    `description` VARCHAR(2048),
    `version` VARCHAR(64) NOT NULL,
    `key_id` VARCHAR(32) NOT NULL,
    `ciphertext` MEDIUMTEXT NOT NULL,
    `created_at` BIGINT NOT NULL,
    `updated_at` BIGINT NOT NULL
);
CREATE INDEX `managed_secrets_namespace` ON `managed_secrets` (`tenant_id`, `namespace`, `key`);
