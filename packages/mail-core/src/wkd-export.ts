// SPDX-License-Identifier: Apache-2.0
/**
 * Web Key Directory (draft-koch-openpgp-webkey-service), advanced method:
 * https://openpgpkey.<domain>/.well-known/openpgpkey/<domain>/hu/<hash>
 *
 * The application writes a static tree of public keys into a folder that only
 * a separate, read-only listener serves. The webmail itself stays private.
 */
import { and, eq, inArray } from 'drizzle-orm';
import type { DrizzleD1Database } from 'drizzle-orm/d1';
import * as schema from '@doota/db/schema';
import { wkdHash, wkdKeyBytes } from './autocrypt';

type Db = DrizzleD1Database<typeof schema>;

/** Relative path → bytes, for every active personal mailbox of the domain. */
export async function wkdFiles(db: Db, domain: string): Promise<Map<string, Uint8Array>> {
  const host = domain.toLowerCase();
  const files = new Map<string, Uint8Array>();
  const base = `.well-known/openpgpkey/${host}`;
  // An empty policy file announces WKD support (required by clients).
  files.set(`${base}/policy`, new Uint8Array());
  const rows = await db.select({ id: schema.mailbox.id, localPart: schema.mailbox.localPart, address: schema.mailbox.address, armored: schema.mailboxPgpKey.publicKeyArmored, revokedAt: schema.mailboxPgpKey.revokedAt })
    .from(schema.mailbox).innerJoin(schema.mailboxPgpKey, eq(schema.mailboxPgpKey.mailboxId, schema.mailbox.id))
    .where(and(eq(schema.mailbox.isActive, true), eq(schema.mailbox.isPersonal, true), eq(schema.mailbox.isService, false)));
  const ids = rows.filter((row) => row.address.toLowerCase().endsWith(`@${host}`)).map((row) => row.id);
  const history = ids.length ? await db.select({ mailboxId: schema.mailboxPgpKeyHistory.mailboxId, armored: schema.mailboxPgpKeyHistory.publicKeyArmored })
    .from(schema.mailboxPgpKeyHistory).where(and(inArray(schema.mailboxPgpKeyHistory.mailboxId, ids), inArray(schema.mailboxPgpKeyHistory.reason, ['replaced', 'revoked']))) : [];
  for (const row of rows) {
    if (!ids.includes(row.id)) continue;
    const bytes = await wkdKeyBytes({ armored: row.armored, revoked: !!row.revokedAt }, history.filter((item) => item.mailboxId === row.id).map((item) => item.armored));
    if (bytes.byteLength) files.set(`${base}/hu/${await wkdHash(row.localPart)}`, bytes);
  }
  return files;
}

/** A cheap fingerprint of everything the directory depends on. */
export async function wkdVersion(db: Db): Promise<string> {
  const keys = await db.select({ id: schema.mailboxPgpKey.mailboxId, at: schema.mailboxPgpKey.updatedAt, revoked: schema.mailboxPgpKey.revokedAt, active: schema.mailbox.isActive })
    .from(schema.mailboxPgpKey).innerJoin(schema.mailbox, eq(schema.mailbox.id, schema.mailboxPgpKey.mailboxId));
  const retired = await db.select({ id: schema.mailboxPgpKeyHistory.id }).from(schema.mailboxPgpKeyHistory);
  return JSON.stringify([keys.map((key) => [key.id, +key.at, key.revoked ? +key.revoked : 0, key.active ? 1 : 0]).sort(), retired.length]);
}
