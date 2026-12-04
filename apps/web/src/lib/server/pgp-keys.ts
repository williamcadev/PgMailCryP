// SPDX-License-Identifier: Apache-2.0
/**
 * Lifecycle of a mailbox's published OpenPGP key.
 *
 * - rotate: same primary key (same fingerprint, so contacts keep their
 *   comparison), new encryption subkey. The private key keeps the old
 *   subkeys, so older mail stays readable.
 * - replace: a new primary key after a compromise. The old key is published
 *   revoked, signed by itself, and the new key signs the same statement.
 *   Correspondents see a new fingerprint and must compare it again.
 * - revoke: a revocation certificate, made while the key was available,
 *   retires a lost or stolen key without any session. Sign-in then stops.
 *
 * The server only ever receives public keys and signatures.
 */
import * as openpgp from 'openpgp';
import { error } from '@sveltejs/kit';
import { and, desc, eq } from 'drizzle-orm';
import type { DrizzleD1Database } from 'drizzle-orm/d1';
import * as schema from '@doota/db/schema';
import * as mail from '@doota/db/mail.schema';
import { readRecipientKey } from '@doota/mail-core/pgp';
import { keyChangeStatement, type KeyChangeKind } from '$lib/shared/pgp-proof';
import { challengeValue, verifyKeyProof } from '$lib/server/auth/pgp-proof';
import { tokenStore } from '$lib/server/auth/escape-hatches';

type Db = DrizzleD1Database<typeof schema>;
const CHALLENGE_TTL_MS = 10 * 60_000;
const challengeId = (userId: string, mailboxId: string) => `pgp-key-change:${userId}:${mailboxId}`;

export const carriesAddress = (key: openpgp.Key, address: string) =>
  key.getUserIDs().some((uid) => uid.toLowerCase() === address || uid.toLowerCase().endsWith(`<${address}>`));

async function currentKey(db: Db, mailboxId: string) {
  const row = await db.query.mailboxPgpKey.findFirst({ where: eq(mail.mailboxPgpKey.mailboxId, mailboxId) });
  if (!row) error(409, 'Aucune clé publiée pour cette boîte.');
  if (row.revokedAt) error(409, 'La clé de cette boîte est révoquée.');
  return { row, key: await readRecipientKey(row.publicKeyArmored) };
}

export async function keyChangeChallenge(userId: string, mailboxId: string) {
  const challenge = challengeValue();
  await tokenStore.dropByIdentifier(challengeId(userId, mailboxId));
  await tokenStore.issue(challengeId(userId, mailboxId), challenge, CHALLENGE_TTL_MS);
  return { challenge };
}

export type KeyChange = {
  userId: string; mailboxId: string; address: string; origin: string; kind: KeyChangeKind;
  publicKeyArmored: string; revokedKeyArmored?: string; currentSignature: string; newSignature?: string;
};

export async function applyKeyChange(db: Db, input: KeyChange) {
  const stored = await tokenStore.consume(challengeId(input.userId, input.mailboxId));
  if (!stored) error(410, 'Demande expirée. Recommence.');
  const { row, key: current } = await currentKey(db, input.mailboxId);
  let next: openpgp.PublicKey;
  try { next = await readRecipientKey(input.publicKeyArmored); } catch { error(400, 'Nouvelle clé publique invalide.'); }
  if (!carriesAddress(next, input.address)) error(400, 'La nouvelle clé ne porte pas l’adresse de la boîte.');
  const from = row.fingerprint, to = next.getFingerprint().toUpperCase();
  const statement = keyChangeStatement({ origin: input.origin, account: input.address, kind: input.kind, from, to, challenge: stored.value });
  if (!await verifyKeyProof(statement, input.currentSignature, current)) error(400, 'Signature de la clé actuelle invalide.');
  let retired = row.publicKeyArmored;
  if (input.kind === 'rotate') {
    if (to !== from) error(400, 'Une rotation garde la même clé principale.');
    const [before, after] = await Promise.all([current.getEncryptionKey(), next.getEncryptionKey()]);
    if (before.getKeyID().equals(after.getKeyID())) error(400, 'La nouvelle clé n’a pas de nouvelle sous-clé de chiffrement.');
  } else {
    if (to === from) error(400, 'Un remplacement exige une nouvelle clé principale.');
    if (!input.newSignature || !await verifyKeyProof(statement, input.newSignature, next)) error(400, 'Signature de la nouvelle clé invalide.');
    let revoked: openpgp.Key;
    try { revoked = await openpgp.readKey({ armoredKey: input.revokedKeyArmored ?? '' }); } catch { error(400, 'Clé révoquée invalide.'); }
    if (revoked.isPrivate() || revoked.getFingerprint().toUpperCase() !== from || !await revoked.isRevoked()) error(400, 'L’ancienne clé doit être publiée révoquée.');
    retired = revoked.armor();
  }
  const now = new Date();
  await db.batch([
    db.insert(mail.mailboxPgpKeyHistory).values({ id: crypto.randomUUID(), mailboxId: input.mailboxId, fingerprint: from, publicKeyArmored: retired, reason: input.kind === 'rotate' ? 'rotated' : 'replaced', retiredAt: now }),
    db.update(mail.mailboxPgpKey).set({ publicKeyArmored: next.armor(), fingerprint: to, updatedAt: now, revokedAt: null })
      .where(and(eq(mail.mailboxPgpKey.mailboxId, input.mailboxId), eq(mail.mailboxPgpKey.fingerprint, from))),
  ]);
  const written = await db.query.mailboxPgpKey.findFirst({ where: eq(mail.mailboxPgpKey.mailboxId, input.mailboxId) });
  if (written?.fingerprint !== to || written.publicKeyArmored !== next.armor()) error(409, 'La clé a changé entre-temps. Recommence.');
  return { fingerprint: to, previous: from };
}

/** Anyone holding a valid revocation certificate for the current key may
 * retire it: only the key itself could have made that signature. */
export async function publishRevocation(db: Db, address: string, revocationCertificate: string) {
  if (revocationCertificate.length > 20_000) error(400, 'Certificat trop volumineux.');
  const box = await db.query.mailbox.findFirst({ where: and(eq(mail.mailbox.address, address.toLowerCase()), eq(mail.mailbox.isPersonal, true)) });
  const row = box ? await db.query.mailboxPgpKey.findFirst({ where: eq(mail.mailboxPgpKey.mailboxId, box.id) }) : undefined;
  // Same answer whether the address exists or not.
  if (!box || !row) error(400, 'Certificat de révocation invalide pour cette adresse.');
  if (row.revokedAt) return { revoked: true, fingerprint: row.fingerprint };
  let revoked: openpgp.Key;
  try {
    const key = await openpgp.readKey({ armoredKey: row.publicKeyArmored });
    ({ publicKey: revoked } = await openpgp.revokeKey({ key, revocationCertificate, format: 'object' }));
  } catch { error(400, 'Certificat de révocation invalide pour cette adresse.'); }
  if (!await revoked.isRevoked()) error(400, 'Certificat de révocation invalide pour cette adresse.');
  const now = new Date();
  await db.batch([
    db.insert(mail.mailboxPgpKeyHistory).values({ id: crypto.randomUUID(), mailboxId: box.id, fingerprint: row.fingerprint, publicKeyArmored: revoked.armor(), reason: 'revoked', retiredAt: now }),
    db.update(mail.mailboxPgpKey).set({ publicKeyArmored: revoked.armor(), revokedAt: now, updatedAt: now }).where(eq(mail.mailboxPgpKey.mailboxId, box.id)),
  ]);
  return { revoked: true, fingerprint: row.fingerprint };
}

export async function keyHistory(db: Db, mailboxId: string) {
  return db.query.mailboxPgpKeyHistory.findMany({
    where: eq(mail.mailboxPgpKeyHistory.mailboxId, mailboxId),
    columns: { fingerprint: true, reason: true, retiredAt: true },
    orderBy: desc(mail.mailboxPgpKeyHistory.retiredAt), limit: 20,
  });
}
