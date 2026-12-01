CREATE TABLE `audit_logs` (
    `id` VARCHAR(128) PRIMARY KEY,
    `timestamp` BIGINT NOT NULL,
    `tenant_id` VARCHAR(150),
    `category` VARCHAR(32) NOT NULL,
    `action` VARCHAR(32) NOT NULL,
    `resource` VARCHAR(32) NOT NULL,
    `namespace` VARCHAR(150),
    `resource_id` VARCHAR(2048),
    `user_id` VARCHAR(256),
    `ip_address` VARCHAR(64),
    `outcome` VARCHAR(32) NOT NULL,
    `status` INTEGER,
    `operation` VARCHAR(256),
    `request_id` VARCHAR(128),
    `account_change` TEXT
) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;
CREATE INDEX `audit_logs_time` ON `audit_logs` (`tenant_id`, `timestamp`, `id`);
CREATE INDEX `audit_logs_actor` ON `audit_logs` (`tenant_id`, `user_id`, `timestamp`);
CREATE INDEX `audit_logs_namespace` ON `audit_logs` (`tenant_id`, `namespace`, `timestamp`);
