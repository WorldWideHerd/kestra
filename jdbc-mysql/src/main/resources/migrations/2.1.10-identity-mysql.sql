CREATE TABLE IF NOT EXISTS identity_users (
    `id` VARCHAR(100) PRIMARY KEY,
    `email` VARCHAR(256) NOT NULL UNIQUE,
    `name` VARCHAR(256) NOT NULL,
    `password_salt` VARCHAR(64) NOT NULL,
    `password_hash` VARCHAR(100) NOT NULL,
    `auth_version` VARCHAR(64) NOT NULL,
    `is_owner` BOOLEAN NOT NULL,
    `disabled` BOOLEAN NOT NULL,
    `created_at` BIGINT NOT NULL
) ENGINE INNODB CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;
CREATE TABLE IF NOT EXISTS identity_sessions (
    `token_hash` VARCHAR(64) PRIMARY KEY,
    `user_id` VARCHAR(100) NOT NULL,
    `auth_version` VARCHAR(64) NOT NULL,
    `expires_at` BIGINT NOT NULL,
    FOREIGN KEY (`user_id`) REFERENCES identity_users(`id`),
    INDEX identity_sessions_expiry (`expires_at`)
) ENGINE INNODB CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;
