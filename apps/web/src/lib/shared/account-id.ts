// SPDX-License-Identifier: Apache-2.0
/**
 * Bundled PgMailCryP account identifiers. The server draws them; they are both
 * the login identifier and the mailbox local part (<id>@<domain>). 32 symbols
 * without look-alikes (no l, o, 0, 1), 10 characters: 50 random bits.
 */
export const ACCOUNT_ID_ALPHABET = 'abcdefghijkmnpqrstuvwxyz23456789';
export const ACCOUNT_ID_LENGTH = 10;
const pattern = new RegExp(`^[${ACCOUNT_ID_ALPHABET}]{${ACCOUNT_ID_LENGTH}}$`);

export function generateAccountId(random: (bytes: Uint8Array) => Uint8Array = (bytes) => crypto.getRandomValues(bytes)): string {
  // 32 divides 256, so masking a byte keeps every symbol equally likely.
  return Array.from(random(new Uint8Array(ACCOUNT_ID_LENGTH)), (byte) => ACCOUNT_ID_ALPHABET[byte & 31]).join('');
}

export function isAccountId(value: string): boolean { return pattern.test(value); }

/** Login accepts the bare identifier or the full mailbox address of this installation. */
export function loginAddress(identifier: string, domain: string): string | null {
  const value = identifier.trim().toLowerCase();
  const local = value.endsWith(`@${domain}`) ? value.slice(0, -domain.length - 1) : value;
  return isAccountId(local) ? `${local}@${domain}` : null;
}
