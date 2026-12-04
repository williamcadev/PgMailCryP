CREATE TABLE `mailbox_pgp_key_history` (
	`id` text PRIMARY KEY NOT NULL,
	`mailbox_id` text NOT NULL,
	`fingerprint` text NOT NULL,
	`public_key_armored` text NOT NULL,
	`reason` text NOT NULL,
	`retired_at` integer NOT NULL,
	FOREIGN KEY (`mailbox_id`) REFERENCES `mailbox`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `mailbox_pgp_key_history_mailbox_idx` ON `mailbox_pgp_key_history` (`mailbox_id`,`retired_at`);--> statement-breakpoint
ALTER TABLE `mailbox_pgp_key` ADD `revoked_at` integer;--> statement-breakpoint
ALTER TABLE `pgp_outbox_recipient` ADD `remote_status` text;