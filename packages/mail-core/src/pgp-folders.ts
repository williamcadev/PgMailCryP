// SPDX-License-Identifier: Apache-2.0
// Organisation of encrypted received mail: a folder, a read mark and the time
// it moved. The server never learns subjects or senders; deleting removes the
// row and the ciphertext blob, nothing else to forget.
import { and, eq, inArray, lt } from "drizzle-orm";
import type { DrizzleD1Database } from "drizzle-orm/d1";
import * as schema from "@doota/db/schema";

type Db = DrizzleD1Database<typeof schema>;
type Storage = { MAIL_RAW: { delete(key: string | string[]): Promise<void> } };

export const PGP_FOLDERS = ["inbox", "archive", "trash"] as const;
export type PgpFolder = (typeof PGP_FOLDERS)[number];
/** Trash empties itself after this long, like most mail services. */
export const PGP_TRASH_DAYS = 30;

/** Removes messages from the trash only: elsewhere a delete first moves there. */
export async function deletePgpInboxMessages(db: Db, env: Storage, mailboxId: string, ids: string[]) {
  if (!ids.length) return 0;
  const removed = await db.delete(schema.pgpInboxMessage)
    .where(and(eq(schema.pgpInboxMessage.mailboxId, mailboxId), eq(schema.pgpInboxMessage.folder, "trash"), inArray(schema.pgpInboxMessage.id, ids)))
    .returning({ r2Key: schema.pgpInboxMessage.r2Key });
  await removeBlobs(env, removed.map((row) => row.r2Key));
  return removed.length;
}

export async function sweepPgpTrash(db: Db, env: Storage, now = Date.now()) {
  const cutoff = new Date(now - PGP_TRASH_DAYS * 86_400_000);
  const removed = await db.delete(schema.pgpInboxMessage)
    .where(and(eq(schema.pgpInboxMessage.folder, "trash"), lt(schema.pgpInboxMessage.movedAt, cutoff)))
    .returning({ r2Key: schema.pgpInboxMessage.r2Key });
  await removeBlobs(env, removed.map((row) => row.r2Key));
  return removed.length;
}

async function removeBlobs(env: Storage, keys: string[]) {
  // A blob left behind is unreadable without its row and costs only space.
  for (const key of keys) await env.MAIL_RAW.delete(key).catch(() => {});
}
