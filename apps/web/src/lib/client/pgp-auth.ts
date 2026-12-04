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
import { MAX_BACKUP_BYTES, protectKey, splitPrivateKeys, stepUp, usesArgon2 } from '$lib/client/pgp-keyring';
import { pgpKeys } from '$lib/client/pgp-session.svelte';
import { myMailboxes } from '$lib/rpc/mailbox.remote';
import { mailboxPgpPublicKey } from '$lib/rpc/pgp.remote';
import { signInStatement } from '$lib/shared/pgp-proof';

const KEY_PREFIX = 'pgmailcryp:key:';
const WRONG = 'Identifiant ou phrase de passe incorrect.';

const carries = (key: openpgp.Key, address: string) =>
  key.getUserIDs().some((uid) => uid.toLowerCase() === address || uid.toLowerCase().endsWith(`<${address}>`));

type Candidate = { current: string; retired: string[] };

/** Encrypted private keys saved on this device; the caller matches the address. */
function deviceKeys(): Candidate[] {
  const found: Candidate[] = [];
  for (let index = 0; index < localStorage.length; index++) {
    const name = localStorage.key(index);
    if (!name?.startsWith(KEY_PREFIX)) continue;
    try {
      const record = JSON.parse(localStorage.getItem(name) ?? '') as { privateKeyArmored?: string; retiredArmored?: string[] };
      if (record.privateKeyArmored) found.push({ current: record.privateKeyArmored, retired: record.retiredArmored ?? [] });
    } catch { /* ignore foreign values */ }
  }
  return found;
}

/** key: the current key, opened. armored: its Argon2-protected copy.
 * retired: older keys (protected) and their opened form, to read older mail. */
export type OpenedKey = { key: openpgp.PrivateKey; armored: string; retired: string[]; retiredKeys: openpgp.PrivateKey[] };

/** Open the key for `address` from a backup file, or from this device. */
export async function openSigningKey(address: string, passphrase: string, file?: File | null): Promise<OpenedKey> {
  const candidates: Candidate[] = [];
  if (file) {
    if (file.size > MAX_BACKUP_BYTES) throw new Error('Fichier de clé trop volumineux.');
    // The current key first; older keys (after a replacement) follow it.
    const [current, ...retired] = splitPrivateKeys(await file.text());
    if (!current) throw new Error('Ce fichier ne contient aucune clé privée OpenPGP.');
    candidates.push({ current, retired });
  } else {
    candidates.push(...deviceKeys());
    if (!candidates.length) throw new Error('Aucune clé de ce compte sur cet appareil : choisis ton fichier de sauvegarde de clé.');
  }
  for (const candidate of candidates) {
    let key: openpgp.PrivateKey;
    try { key = await openpgp.readPrivateKey({ armoredKey: candidate.current }); } catch { continue; }
    if (!carries(key, address)) continue;
    let plain: openpgp.PrivateKey;
    try { plain = key.isDecrypted() ? key : await openpgp.decryptKey({ privateKey: key, passphrase }); }
    catch { throw new Error(WRONG); }
    // Store only a passphrase-protected copy, with Argon2 even when the
    // backup still used the older protection.
    const protectedKey = !key.isDecrypted() && usesArgon2(key) ? key : await protectKey(plain, passphrase);
    const retiredKeys: openpgp.PrivateKey[] = [];
    for (const armored of candidate.retired) {
      try { retiredKeys.push(await openpgp.decryptKey({ privateKey: await openpgp.readPrivateKey({ armoredKey: armored }), passphrase })); }
      catch { /* an unreadable older key only hides older mail */ }
    }
    return { key: plain, armored: protectedKey.armor(), retired: candidate.retired, retiredKeys };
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

/** Once signed in: keep the protected key on this device and open it in this
 * tab. `stale` counts mailboxes whose published encryption subkey this key
 * does not hold (a backup from before a rotation). */
export async function keepSignedInKey(opened: OpenedKey): Promise<number> {
  const session = await authClient.getSession();
  const userId = session.data?.user.id;
  if (!userId) return 0;
  const fingerprint = opened.key.getFingerprint().toUpperCase();
  let count = 0;
  for (const box of (await myMailboxes()).filter((item) => item.isPersonal)) {
    const published = await mailboxPgpPublicKey(box.id);
    if (published?.fingerprint !== fingerprint) continue;
    await saveDeviceKey(localStorage, userId, box.id, opened.armored, opened.retired);
    pgpKeys.set(userId, box.id, opened.key, opened.retiredKeys);
    count++;
  }
  return count;
}

/** True when the opened key cannot decrypt mail sent to the published key. */
export async function missesPublishedSubkey(opened: OpenedKey, publicKeyArmored: string): Promise<boolean> {
  const encryption = await (await openpgp.readKey({ armoredKey: publicKeyArmored })).getEncryptionKey().catch(() => null);
  return !encryption || !opened.key.getKeys().some((part) => part.getKeyID().equals(encryption.getKeyID()));
}

/** Right after signing in, the key is still open: confirm once so that the
 * next ten minutes of security changes do not ask for the passphrase again. */
export async function confirmAfterSignIn(opened: OpenedKey) {
  try { await stepUp(opened.key); } catch { /* asked again when needed */ }
}
