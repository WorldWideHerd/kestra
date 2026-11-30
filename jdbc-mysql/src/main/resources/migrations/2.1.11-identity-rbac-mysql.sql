ALTER TABLE `identity_users` ADD COLUMN `role` VARCHAR(16) NOT NULL DEFAULT 'VIEWER';
ALTER TABLE `identity_users` ADD COLUMN `namespaces` TEXT NOT NULL DEFAULT ('[]');
UPDATE `identity_users` SET `role` = 'ADMIN', `namespaces` = '["*"]' WHERE `is_owner` = TRUE;
