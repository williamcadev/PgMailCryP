// SPDX-License-Identifier: Apache-2.0
/**
 * Sign-in and account creation with the mailbox's OpenPGP key. The passphrase
 * opens the private key in this tab only; the server receives a detached
 * signature over a single-use challenge and the public key, never the
 * passphrase or the private key.
 */
import * as openpgp from 'openpgp';
import { authClient } from '$lib/client/auth-client';
import { saveDeviceKey } from '$lib/client/pgp-local';
import { pgpKeys } from '$lib/client/pgp-session.svelte';
import { myMailboxes } from '$lib/rpc/mailbox.remote';
import { mailboxPgpPublicKey } from '$lib/rpc/pgp.remote';
import { signInStatement } from '$lib/shared/pgp-proof';

const KEY_PREFIX = 'pgmailcryp:key:';
const WRONG = 'Identifiant ou phrase de passe incorrect.';

const carries = (key: openpgp.Key, address: string) =>
  key.getUserIDs().some((uid) => uid.toLowerCase() === address || uid.toLowerCase().endsWith(`<${address}>`));

/** Encrypted private keys saved on this device; the caller matches the address. */
function deviceKeys(): string[] {
  const found: string[] = [];
  for (let index = 0; index < localStorage.length; index++) {
    const name = localStorage.key(index);
    if (!name?.startsWith(KEY_PREFIX)) continue;
    try {
      const record = JSON.parse(localStorage.getItem(name) ?? '') as { privateKeyArmored?: string };
      if (record.privateKeyArmored) found.push(record.privateKeyArmored);
    } catch { /* ignore foreign values */ }
  }
  return found;
}

export type OpenedKey = { key: openpgp.PrivateKey; armored: string };

/** Open the key for `address` from a backup file, or from this device. */
export async function openSigningKey(address: string, passphrase: string, file?: File | null): Promise<OpenedKey> {
  const candidates: string[] = [];
  if (file) {
    if (file.size > 100_000) throw new Error('Fichier de clé trop volumineux.');
    candidates.push(await file.text());
  } else {
    candidates.push(...deviceKeys());
    if (!candidates.length) throw new Error('Aucune clé de ce compte sur cet appareil : choisis ton fichier de sauvegarde de clé.');
  }
  for (const armored of candidates) {
    let key: openpgp.PrivateKey;
    try { key = await openpgp.readPrivateKey({ armoredKey: armored }); } catch { continue; }
    if (!carries(key, address)) continue;
    try {
      const plain = key.isDecrypted() ? key : await openpgp.decryptKey({ privateKey: key, passphrase });
      // Store only a passphrase-protected copy, even when the backup was not.
      const protectedKey = key.isDecrypted() ? await openpgp.encryptKey({ privateKey: plain, passphrase }) : key;
      return { key: plain, armored: protectedKey.armor() };
    } catch { throw new Error(WRONG); }
  }
  throw new Error(file ? 'Ce fichier ne contient pas la clé de cet identifiant.' : 'Aucune clé de ce compte sur cet appareil : choisis ton fichier de sauvegarde de clé.');
}

export async function signText(key: openpgp.PrivateKey, text: string): Promise<string> {
  return await openpgp.sign({ message: await openpgp.createMessage({ text }), signingKeys: key, detached: true, format: 'armored' }) as string;
}

/** Sign a fresh server challenge. Returns whether TOTP is still required. */
export async function signInWithKey(address: string, key: openpgp.PrivateKey): Promise<{ twoFactor: boolean }> {
  const challenge = await authClient.$fetch<{ challengeId: string; challenge: string }>('/sign-in/pgp/challenge', { method: 'POST', body: { email: address } });
  if (challenge.error || !challenge.data) throw new Error(challenge.error?.message ?? 'Connexion impossible pour le moment.');
  const signature = await signText(key, signInStatement({ origin: window.location.origin, account: address, challenge: challenge.data.challenge }));
  const result = await authClient.$fetch<{ twoFactorRedirect?: boolean }>('/sign-in/pgp', { method: 'POST', body: { challengeId: challenge.data.challengeId, signature } });
  if (result.error) throw new Error(result.error.message ?? WRONG);
  return { twoFactor: !!result.data?.twoFactorRedirect };
}

/** Once signed in: keep the protected key on this device and open it in this tab. */
export async function keepSignedInKey(opened: OpenedKey): Promise<number> {
  const session = await authClient.getSession();
  const userId = session.data?.user.id;
  if (!userId) return 0;
  const fingerprint = opened.key.getFingerprint().toUpperCase();
  let count = 0;
  for (const box of (await myMailboxes()).filter((item) => item.isPersonal)) {
    const published = await mailboxPgpPublicKey(box.id);
    if (published?.fingerprint !== fingerprint) continue;
    await saveDeviceKey(localStorage, userId, box.id, opened.armored);
    pgpKeys.set(userId, box.id, opened.key);
    count++;
  }
  return count;
}
