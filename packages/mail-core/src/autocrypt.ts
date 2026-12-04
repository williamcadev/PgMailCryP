// SPDX-License-Identifier: Apache-2.0
/**
 * Autocrypt (Level 1) and Web Key Directory helpers: how correspondents on
 * other servers find the mailbox's public key without asking for it.
 *
 * Only public material leaves: the primary key, the user ID of the address and
 * the subkeys that are still valid. A revoked key is never advertised.
 */
import * as openpgp from 'openpgp';

const MAX_KEYDATA_BYTES = 12 * 1024;

/** The minimal binary key Autocrypt carries, or null when it must not be sent. */
export async function minimalPublicKey(armored: string, address: string): Promise<Uint8Array | null> {
  const key = await openpgp.readKey({ armoredKey: armored });
  if (await key.isRevoked()) return null;
  const wanted = address.toLowerCase();
  const users = key.users.filter((user) => {
    const email = user.userID?.email?.toLowerCase();
    return email === wanted;
  });
  if (!users.length) return null;
  const subkeys = [];
  // verify() throws for a revoked, expired or badly bound subkey.
  for (const subkey of key.subkeys) if (await subkey.verify().then(() => true, () => false)) subkeys.push(subkey);
  key.users = users.slice(0, 1);
  key.subkeys = subkeys;
  if (!(await key.getEncryptionKey().catch(() => null))) return null;
  const bytes = key.write();
  return bytes.byteLength <= MAX_KEYDATA_BYTES ? bytes : null;
}

function base64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 8192) binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(binary);
}

/** `Autocrypt:` header value, folded for SMTP (lines under 78 characters). */
export async function autocryptHeader(armored: string, address: string): Promise<string | null> {
  const bytes = await minimalPublicKey(armored, address);
  if (!bytes) return null;
  const data = base64(bytes).match(/.{1,72}/g)!.join('\r\n ');
  return `addr=${address.toLowerCase()}; prefer-encrypt=mutual; keydata=\r\n ${data}`;
}

const ZBASE32 = 'ybndrfg8ejkmcpqxot1uwisza345h769';

/** z-base-32 of the 20-byte SHA-1 of the lowercased local part (WKD hash). */
export async function wkdHash(localPart: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-1', new TextEncoder().encode(localPart.toLowerCase())));
  let bits = 0, value = 0, out = '';
  for (const byte of digest) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += ZBASE32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += ZBASE32[(value << (5 - bits)) & 31];
  return out;
}

/**
 * Binary keys WKD serves for one address: the current key (when not revoked)
 * followed by retired keys published revoked, so a client that cached an old
 * key learns it is no longer valid.
 */
export async function wkdKeyBytes(current: { armored: string; revoked: boolean }, revokedHistory: string[]): Promise<Uint8Array> {
  const parts: Uint8Array[] = [];
  const add = async (armored: string, onlyRevoked: boolean) => {
    try {
      const key = await openpgp.readKey({ armoredKey: armored });
      if (onlyRevoked && !(await key.isRevoked())) return;
      parts.push(key.write());
    } catch { /* a damaged history row is left out */ }
  };
  await add(current.armored, current.revoked);
  for (const armored of revokedHistory.slice(0, 20)) await add(armored, true);
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.byteLength, 0));
  let at = 0;
  for (const part of parts) { out.set(part, at); at += part.byteLength; }
  return out;
}
