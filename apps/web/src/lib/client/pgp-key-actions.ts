// SPDX-License-Identifier: Apache-2.0
/**
 * Actions on the account's own mailbox key, from Sécurité. Each one opens the
 * key with the passphrase in this tab, signs what the server needs, keeps an
 * Argon2-protected copy on this device and hands back a new backup file.
 */
import * as openpgp from 'openpgp';
import { authClient } from '$lib/client/auth-client';
import { openSigningKey, type OpenedKey } from '$lib/client/pgp-auth';
import { backupText, protectKey, replacementKey, revocationCertificate, rotateEncryptionSubkey, signKeyChange, stepUp } from '$lib/client/pgp-keyring';
import { saveDeviceKey } from '$lib/client/pgp-local';
import { pgpKeys } from '$lib/client/pgp-session.svelte';
import { changeMailboxPgpKey, pgpKeyChangeChallenge } from '$lib/rpc/pgp.remote';

export type Mailbox = { id: string; address: string; localPart?: string };

async function account() {
  const session = await authClient.getSession();
  const user = session.data?.user;
  if (!user) throw new Error('Session expirée : reconnecte-toi.');
  return { userId: user.id, address: user.email.toLowerCase() };
}

const fileName = (box: Mailbox, kind: string) => `pgmailcryp-${box.address.split('@')[0]}-${kind}.asc`;

/** Re-protect every key with Argon2 and return a fresh backup file. */
export async function freshBackup(box: Mailbox, passphrase: string, file?: File | null) {
  const { userId, address } = await account();
  const opened = await openSigningKey(address, passphrase, file);
  const current = (await protectKey(opened.key, passphrase)).armor();
  const retired = await Promise.all(opened.retiredKeys.map(async (key) => (await protectKey(key, passphrase)).armor()));
  await saveDeviceKey(localStorage, userId, box.id, current, retired);
  pgpKeys.set(userId, box.id, opened.key, opened.retiredKeys);
  return { name: fileName(box, 'cle-privee'), text: backupText(current, retired) };
}

export async function revocationFile(box: Mailbox, passphrase: string, file?: File | null) {
  const { address } = await account();
  const opened = await openSigningKey(address, passphrase, file);
  return { name: fileName(box, 'certificat-revocation'), text: await revocationCertificate(opened.key) };
}

async function change(box: Mailbox, opened: OpenedKey, kind: 'rotate' | 'replace', next: openpgp.PrivateKey, revokedKeyArmored?: string) {
  const { address } = await account();
  // The key is open now: this signature is the fresh confirmation.
  await stepUp(opened.key);
  const { challenge } = await pgpKeyChangeChallenge(box.id);
  const from = opened.key.getFingerprint().toUpperCase(), to = next.getFingerprint().toUpperCase();
  const signers = kind === 'replace' ? [opened.key, next] : [opened.key];
  const [currentSignature, newSignature] = await signKeyChange(signers, { account: address, kind, from, to, challenge });
  return changeMailboxPgpKey({ mailboxId: box.id, kind, publicKeyArmored: next.toPublic().armor(), revokedKeyArmored, currentSignature, newSignature });
}

/** Routine rotation: new encryption subkey, same fingerprint. */
export async function rotateKey(box: Mailbox, passphrase: string, file?: File | null) {
  const { userId, address } = await account();
  const opened = await openSigningKey(address, passphrase, file);
  const rotated = await rotateEncryptionSubkey(opened.key);
  await change(box, opened, 'rotate', rotated);
  const current = (await protectKey(rotated, passphrase)).armor();
  await saveDeviceKey(localStorage, userId, box.id, current, opened.retired);
  pgpKeys.set(userId, box.id, rotated, opened.retiredKeys);
  return { name: fileName(box, 'cle-privee'), text: backupText(current, opened.retired) };
}

/** After a compromise: new primary key, old key published revoked and kept
 * on the device only to read older mail. */
export async function replaceKey(box: Mailbox, passphrase: string, file?: File | null) {
  const { userId, address } = await account();
  const opened = await openSigningKey(address, passphrase, file);
  const { next, revokedPublicArmored } = await replacementKey(opened.key, address);
  const result = await change(box, opened, 'replace', next, revokedPublicArmored);
  const current = (await protectKey(next, passphrase)).armor();
  const previous = (await protectKey(opened.key, passphrase)).armor();
  const retired = [previous, ...opened.retired];
  await saveDeviceKey(localStorage, userId, box.id, current, retired);
  pgpKeys.set(userId, box.id, next, [opened.key, ...opened.retiredKeys]);
  return { name: fileName(box, 'cle-privee'), text: backupText(current, retired), fingerprint: result.fingerprint };
}
