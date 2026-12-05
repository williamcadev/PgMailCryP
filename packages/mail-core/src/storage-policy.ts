// SPDX-License-Identifier: Apache-2.0
// Disk and per-mailbox limits, decided inside the SMTP transaction: a full
// disk or a full mailbox answers a TEMPORARY refusal, so the sender's server
// keeps the message and retries, instead of this server accepting then
// bouncing (or corrupting its store).

export type Storage = { free(): { bytes: number; percent: number }; mailboxBytes(mailboxId: string): number };
export const MIN_FREE_BYTES = 1024 ** 3;
export const MIN_FREE_PERCENT = 3;
export type Refusal = { status: number; enhanced_status: string; message: string };

export function diskRefusal(storage: Storage | undefined, incomingBytes = 0): Refusal | null {
  if (!storage) return null;
  const free = storage.free();
  if (free.bytes - incomingBytes < MIN_FREE_BYTES || free.percent < MIN_FREE_PERCENT) {
    return { status: 452, enhanced_status: '4.3.1', message: 'Insufficient system storage, try again later' };
  }
  return null;
}

/** Quota in MiB; 0 or missing means unlimited. */
export function quotaBytes(value: string | number | undefined): number {
  const mb = Number(value ?? 0);
  return Number.isFinite(mb) && mb > 0 ? mb * 1024 * 1024 : 0;
}

export function mailboxRefusal(storage: Storage | undefined, mailboxIds: string[], quota: number, incomingBytes: number): Refusal | null {
  if (!storage || !quota) return null;
  // Stored ciphertext is armored: about 1.37× the received message.
  const expected = Math.ceil(incomingBytes * 1.4);
  for (const id of mailboxIds) {
    if (storage.mailboxBytes(id) + expected > quota) return { status: 452, enhanced_status: '4.2.2', message: 'Mailbox full, try again later' };
  }
  return null;
}
