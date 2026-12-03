// SPDX-License-Identifier: Apache-2.0
// Escape hatch: invitation codes live in Better Auth's `verification` table.
// Only a SHA-256 of each code is stored, so the database never holds a usable
// code; the administrator sees each one once, when it is drawn.
import { and, eq, gt, like, lte } from 'drizzle-orm';
import type { DrizzleD1Database } from 'drizzle-orm/d1';
import * as schema from '@doota/db/schema';

type Db = DrizzleD1Database<typeof schema>;
const PREFIX = 'pgm-invite:';
export const INVITE_TTL_MS = 7 * 24 * 3_600_000;
export const MAX_ACTIVE_INVITES = 50;
// Crockford base32: no I, L, O or U, so a code survives being read aloud.
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const LENGTH = 20; // 100 random bits

/** Uppercase, drop separators and fold look-alikes; null if not a code. */
export function normalizeInvite(input: string): string | null {
  const code = input.toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  return code.length === LENGTH && [...code].every((c) => ALPHABET.includes(c)) ? code : null;
}

function drawCode() {
  const bytes = crypto.getRandomValues(new Uint8Array(LENGTH));
  const code = [...bytes].map((b) => ALPHABET[b & 31]).join(''); // 256 is a multiple of 32: unbiased
  return code.match(/.{5}/g)!.join('-');
}

async function identifier(code: string) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(code));
  return PREFIX + [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/** Active invitations, without their codes. */
export async function listInvites(db: Db) {
  const rows = await db.select({ id: schema.verification.id, createdAt: schema.verification.createdAt, expiresAt: schema.verification.expiresAt })
    .from(schema.verification).where(and(like(schema.verification.identifier, `${PREFIX}%`), gt(schema.verification.expiresAt, new Date())));
  return rows.sort((a, b) => a.expiresAt.getTime() - b.expiresAt.getTime());
}

/** Draw `count` single-use codes. Returned once, never stored in clear. */
export async function issueInvites(db: Db, createdBy: string, count: number): Promise<string[]> {
  await db.delete(schema.verification).where(and(like(schema.verification.identifier, `${PREFIX}%`), lte(schema.verification.expiresAt, new Date())));
  if ((await listInvites(db)).length + count > MAX_ACTIVE_INVITES) throw new RangeError('too many active invitations');
  const codes = Array.from({ length: count }, drawCode);
  const expiresAt = new Date(Date.now() + INVITE_TTL_MS);
  for (const code of codes) {
    await db.insert(schema.verification).values({ id: crypto.randomUUID(), identifier: await identifier(normalizeInvite(code)!), value: JSON.stringify({ createdBy }), expiresAt });
  }
  return codes;
}

export async function revokeInvite(db: Db, id: string) {
  const removed = await db.delete(schema.verification).where(and(eq(schema.verification.id, id), like(schema.verification.identifier, `${PREFIX}%`))).returning({ id: schema.verification.id });
  return removed.length > 0;
}

type Consumed = typeof schema.verification.$inferSelect;
/** Atomically take a valid code: one DELETE … RETURNING, so two concurrent
 * registrations can never both use it. */
export async function consumeInvite(db: Db, input: string): Promise<Consumed | null> {
  const code = normalizeInvite(input);
  if (!code) return null;
  const [row] = await db.delete(schema.verification)
    .where(and(eq(schema.verification.identifier, await identifier(code)), gt(schema.verification.expiresAt, new Date()))).returning();
  return row ?? null;
}

/** True when the code exists and has not expired, without taking it. */
export async function inviteIsValid(db: Db, input: string): Promise<boolean> {
  const code = normalizeInvite(input);
  if (!code) return false;
  return !!await db.query.verification.findFirst({ where: and(eq(schema.verification.identifier, await identifier(code)), gt(schema.verification.expiresAt, new Date())), columns: { id: true } });
}

/** Give a code back when the account it paid for could not be created. */
export async function restoreInvite(db: Db, row: Consumed) {
  await db.insert(schema.verification).values(row).onConflictDoNothing();
}
