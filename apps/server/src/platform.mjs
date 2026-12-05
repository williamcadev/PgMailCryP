// SPDX-License-Identifier: Apache-2.0
import { resolve, join } from 'node:path';
import { mkdirSync, statfsSync } from 'node:fs';
import { SqliteDatabase, migrate } from './sqlite.mjs';
import { FileObjects } from './objects.mjs';
import { SqliteKv } from './kv.mjs';
import { SqliteQueue } from './queue.mjs';

const unconfiguredSender = { async send() { throw new Error('Native transactional SMTP sender is not configured'); } };

/**
 * A bundled installation has no password sign-in: password hashes left from
 * before the OpenPGP sign-in are deleted at startup, with secure_delete so
 * the freed pages are overwritten, then the WAL is checkpointed and truncated.
 * Returns the number of credentials removed.
 */
export function dropPasswordCredentials(database) {
  const sqlite = database.sqlite;
  const exists = sqlite.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='account'").get();
  if (!exists) return 0;
  const { n } = sqlite.prepare("SELECT count(*) n FROM account WHERE provider_id = 'credential' OR password IS NOT NULL").get();
  if (!n) return 0;
  sqlite.exec('PRAGMA secure_delete = ON');
  sqlite.exec("DELETE FROM account WHERE provider_id = 'credential'; UPDATE account SET password = NULL WHERE password IS NOT NULL");
  sqlite.exec('PRAGMA wal_checkpoint(TRUNCATE)');
  return n;
}

/** Free space where mail is stored, and bytes of received mail per mailbox. */
export function storage(database, directory, stat = statfsSync) {
  return {
    free() { const s = stat(directory); return { bytes: s.bavail * s.bsize, percent: s.blocks ? (100 * s.bavail) / s.blocks : 100 }; },
    mailboxBytes(mailboxId) {
      return Number(database.sqlite.prepare('SELECT coalesce(sum(o.size), 0) AS n FROM pgp_inbox_message m JOIN pgmailcryp_objects o ON o.key = m.r2_key WHERE m.mailbox_id = ?').get(mailboxId).n);
    },
  };
}

export function createPlatform({ directory, migrations, secrets, variables = {}, emailSender = unconfiguredSender, bundled = false }) {
  process.umask(0o077);
  directory = resolve(directory); mkdirSync(directory, { recursive: true, mode: 0o700 });
  const database = new SqliteDatabase(join(directory, 'mail.sqlite'));
  migrate(database, migrations);
  if (bundled) { const removed = dropPasswordCredentials(database); if (removed) console.log(`pgmailcryp: ${removed} stored password credential(s) deleted (OpenPGP sign-in only)`); }
  const objects = new FileObjects(database, join(directory, 'objects'));
  const outbound = new SqliteQueue(database, 'mail-outbound');
  const inbound = new SqliteQueue(database, 'mail-inbound');
  const webhook = new SqliteQueue(database, 'webhooks');
  const pending = new Set();
  const env = { ...secrets, ...variables, DB: database, MAIL_RAW: objects, AUTH_KV: new SqliteKv(database), MAIL_QUEUE: inbound, MAIL_OUT_QUEUE: outbound, WEBHOOK_QUEUE: webhook,
    // Never fall through to the historical development mailer that logs bodies.
    EMAIL_SENDER: emailSender,
    STORAGE: storage(database, directory),
  };
  return { database, objects, outbound, inbound, webhook, env, directory,
    requestPlatform() { return { env, ctx: { waitUntil(promise) { const task = Promise.resolve(promise).catch(() => {}).finally(() => pending.delete(task)); pending.add(task); }, passThroughOnException() {}, props: {} } }; },
    async close() { while (pending.size) await Promise.allSettled([...pending]); database.close(); },
  };
}
