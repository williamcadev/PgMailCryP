// SPDX-License-Identifier: Apache-2.0
/**
 * Attempt counters per account, not per network address. Behind Tor every
 * visitor reaches the server from the same socket: an address-based limit
 * would let one visitor lock everybody out, and would not slow an attempt on
 * one account. Counters live in Better Auth's verification table, so they
 * survive a restart and expire on their own.
 */
type Adapter = {
  findVerificationValue: (identifier: string) => Promise<{ value: string; expiresAt: Date } | null | undefined>;
  createVerificationValue: (data: { identifier: string; value: string; expiresAt: Date }) => Promise<unknown>;
  updateVerificationByIdentifier: (identifier: string, data: { value: string }) => Promise<unknown>;
  deleteVerificationByIdentifier: (identifier: string) => Promise<unknown>;
};

export type AccountLimit = { kind: string; max: number; windowMs: number };

/** Challenges asked for one account, failed key proofs on one account. */
export const CHALLENGE_LIMIT: AccountLimit = { kind: 'challenge', max: 12, windowMs: 10 * 60_000 };
export const FAILURE_LIMIT: AccountLimit = { kind: 'failure', max: 5, windowMs: 15 * 60_000 };

const identifier = (limit: AccountLimit, account: string) => `pgp-limit:${limit.kind}:${account.toLowerCase()}`;

async function current(adapter: Adapter, limit: AccountLimit, account: string) {
  const record = await adapter.findVerificationValue(identifier(limit, account));
  if (!record || new Date(record.expiresAt).getTime() <= Date.now()) return null;
  const count = Number(record.value);
  return Number.isSafeInteger(count) && count >= 0 ? count : null;
}

/** True when this account already used its attempts for the window. */
export async function limitReached(adapter: Adapter, limit: AccountLimit, account: string): Promise<boolean> {
  return ((await current(adapter, limit, account)) ?? 0) >= limit.max;
}

/** Count one attempt; the window starts at the first one. */
export async function countAttempt(adapter: Adapter, limit: AccountLimit, account: string): Promise<number> {
  const count = await current(adapter, limit, account);
  if (count === null) {
    await adapter.deleteVerificationByIdentifier(identifier(limit, account));
    await adapter.createVerificationValue({ identifier: identifier(limit, account), value: '1', expiresAt: new Date(Date.now() + limit.windowMs) });
    return 1;
  }
  await adapter.updateVerificationByIdentifier(identifier(limit, account), { value: String(count + 1) });
  return count + 1;
}

export async function clearAttempts(adapter: Adapter, limit: AccountLimit, account: string) {
  await adapter.deleteVerificationByIdentifier(identifier(limit, account));
}
