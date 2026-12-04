// SPDX-License-Identifier: Apache-2.0
// Unlocked OpenPGP keys for this tab only, shared by the composer drawer and
// the OpenPGP mailbox page. Memory only: a reload, a lock or closing the tab
// forgets them; nothing here is ever written to storage.
import * as openpgp from 'openpgp';
import { deletePgpDraft, mailboxPgpPublicKey, sendPgpMessage } from '$lib/rpc/pgp.remote';
import { myMailboxes } from '$lib/rpc/mailbox.remote';
import { encryptPgpMail, type PgpAttachment, type PgpCompose, type PgpContact } from '$lib/client/pgp-compose';
import { loadDeviceKey, removeLocalPgpDraft, saveDeviceKey, saveLocalPgpDraft, type DevicePgpKey, type LocalPgpDraft } from '$lib/client/pgp-local';
import { protectKey, splitPrivateKeys, usesArgon2 } from '$lib/client/pgp-keyring';
import { syncContacts } from '$lib/client/pgp-contacts.svelte';

const unlocked = $state<Record<string, openpgp.PrivateKey>>({});
// Keys replaced after a compromise: only to read older mail, never to sign.
const retired: Record<string, openpgp.PrivateKey[]> = {};
const slot = (userId: string, mailboxId: string) => `${userId}:${mailboxId}`;

export const pgpKeys = {
  get: (userId: string, mailboxId: string): openpgp.PrivateKey | null => unlocked[slot(userId, mailboxId)] ?? null,
  /** Current key first, then older keys: everything that may decrypt. */
  all: (userId: string, mailboxId: string): openpgp.PrivateKey[] => {
    const current = unlocked[slot(userId, mailboxId)];
    return current ? [current, ...(retired[slot(userId, mailboxId)] ?? [])] : [];
  },
  set: (userId: string, mailboxId: string, key: openpgp.PrivateKey, older: openpgp.PrivateKey[] = []) => {
    unlocked[slot(userId, mailboxId)] = key;
    retired[slot(userId, mailboxId)] = older;
    // An unlocked key also restores the contact book saved on the server.
    if (typeof localStorage !== 'undefined') void syncContacts(userId, mailboxId, key).catch(() => {});
  },
  /** Open this device's stored keys for one mailbox with the passphrase. */
  unlock: async (userId: string, mailboxId: string, device: DevicePgpKey, passphrase: string) => {
    const open = async (armored: string) => openpgp.decryptKey({ privateKey: await openpgp.readPrivateKey({ armoredKey: armored }), passphrase });
    const key = await open(device.privateKeyArmored);
    const older = await Promise.all((device.retiredArmored ?? []).map(open));
    pgpKeys.set(userId, mailboxId, key, older);
    return key;
  },
  forget: (userId: string, mailboxId: string) => { delete unlocked[slot(userId, mailboxId)]; delete retired[slot(userId, mailboxId)]; },
};

export type SendScope = { internalOnly: boolean; domain: string } | null | undefined;

/** Refuse, before any encryption, recipients the administrator does not allow. */
export function checkScope(value: PgpCompose, scope: SendScope) {
  if (!scope?.internalOnly) return;
  const outside = [...value.to, ...value.cc, ...value.bcc].filter((address) => address.split('@').pop()?.toLowerCase() !== scope.domain);
  if (outside.length) throw new Error(`L’administrateur de ce serveur limite l’envoi aux adresses @${scope.domain}. Retire : ${outside.join(', ')}`);
}

/** Encrypt on this device, keep the ciphertext as a pending local copy, then
 * send it. A retry reuses the same pending item, so the server can dedupe. */
export async function sendEncrypted(input: { userId: string; mailboxId: string; key: openpgp.PrivateKey; publishedFingerprint: string; contacts: PgpContact[]; value: PgpCompose; id: string; revision: number; pending: LocalPgpDraft | null; scope: SendScope; onPending?: (item: LocalPgpDraft) => void }) {
  const { userId, mailboxId, key } = input;
  if (key.getFingerprint().toUpperCase() !== input.publishedFingerprint) throw new Error('La clé locale ne correspond pas à cette boîte.');
  let item = input.pending;
  if (!item) {
    checkScope(input.value, input.scope);
    const domain = input.value.from.split('@')[1];
    const encrypted = await encryptPgpMail(input.value, key, input.contacts, `<${input.id}@${domain}>`);
    item = { scope: '', id: input.id, revision: input.revision, ciphertext: encrypted.ciphertext, updatedAt: Date.now(), kind: 'pending', routing: { to: input.value.to, cc: input.value.cc, bcc: input.value.bcc } };
    await saveLocalPgpDraft(userId, mailboxId, item);
    input.onPending?.(item);
  }
  if (!item.routing) throw new Error('Enveloppe d’envoi locale manquante.');
  await sendPgpMessage({ mailboxId, id: item.id, ...item.routing, ciphertext: item.ciphertext });
  await removeLocalPgpDraft(userId, mailboxId, item.id, 'pending');
  if (item.revision > 0) await deletePgpDraft({ mailboxId, id: item.id, revision: item.revision }).catch(() => {});
  await removeLocalPgpDraft(userId, mailboxId, item.id);
}

/** What the Compose drawer starts from: a reply, a forward or a saved draft. */
export type PgpPrefill = { to?: string; cc?: string; bcc?: string; subject?: string; text?: string; inReplyTo?: string; references?: string; attachments?: PgpAttachment[]; draftId?: string; revision?: number };

/**
 * Right after signing in: open the key of each personal mailbox with the
 * passphrase typed on the login page. The passphrase never leaves this tab.
 * Tor Browser erases device storage on exit, so a backup file may be given;
 * it is accepted only if it matches the published key. Returns how many
 * mailboxes were unlocked.
 */
export async function unlockAtLogin(userId: string, passphrase: string, file?: File | null): Promise<number> {
  let opened = 0;
  for (const box of (await myMailboxes()).filter((item) => item.isPersonal)) {
    const published = await mailboxPgpPublicKey(box.id);
    if (!published) continue;
    let device = loadDeviceKey(localStorage, userId, box.id);
    if (!device && file) {
      if (file.size > 400_000) throw new Error('Fichier de clé trop volumineux.');
      const [current, ...older] = splitPrivateKeys(await file.text());
      if (!current) continue;
      const key = await openpgp.readPrivateKey({ armoredKey: current });
      if (key.getFingerprint().toUpperCase() !== published.fingerprint) continue;
      const plain = key.isDecrypted() ? key : await openpgp.decryptKey({ privateKey: key, passphrase });
      const stored = !key.isDecrypted() && usesArgon2(key) ? key : await protectKey(plain, passphrase);
      device = await saveDeviceKey(localStorage, userId, box.id, stored.armor(), older);
    }
    if (!device || device.fingerprint !== published.fingerprint) continue;
    await pgpKeys.unlock(userId, box.id, device, passphrase);
    opened++;
  }
  return opened;
}
