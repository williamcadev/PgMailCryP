ALTER TABLE `pgp_inbox_message` ADD `folder` text DEFAULT 'inbox' NOT NULL;--> statement-breakpoint
ALTER TABLE `pgp_inbox_message` ADD `read_at` integer;--> statement-breakpoint
ALTER TABLE `pgp_inbox_message` ADD `moved_at` integer;--> statement-breakpoint
CREATE INDEX `pgp_inbox_mailbox_folder_idx` ON `pgp_inbox_message` (`mailbox_id`,`folder`,`received_at`);