// SPDX-License-Identifier: Apache-2.0
// Contact book: pinned recipient keys whose fingerprints were compared by the
// user. The device keeps a copy; the server keeps a copy encrypted to the
// mailbox key and signed by it, so it survives Tor Browser's erasure and a
// change of device, while the server can neither read nor forge it.
import * as openpgp from 'openpgp';
import { readPgpContactBook, savePgpContactBook } from '$lib/rpc/pgp.remote';
import { loadPgpContacts, savePgpContacts } from '$lib/client/pgp-local';
import type { PgpContact } from '$lib/client/pgp-compose';

type Book = { version: 1; contacts: PgpContact[]; removed: Record<string, number> };
const state = $state<{ list: PgpContact[]; revision: number; synced: boolean; error: string }>({ list: [], revision: 0, synced: false, error: '' });
let removed: Record<string, number> = {};
const removedKey = (userId: string) => `pgmailcryp:contacts-removed:${encodeURIComponent(userId)}`;

export const contacts = {
  get list() { return state.list; },
  get synced() { return state.synced; },
  get error() { return state.error; },
};

/** Device copy only: available before the key is unlocked. */
export function loadContacts(userId: string) {
  state.list = loadPgpContacts(localStorage, userId);
  try { removed = JSON.parse(localStorage.getItem(removedKey(userId)) ?? '{}'); } catch { removed = {}; }
  return state.list;
}

function keep(userId: string, list: PgpContact[]) {
  const sorted = [...list].sort((a, b) => a.address.localeCompare(b.address));
  savePgpContacts(localStorage, userId, sorted);
  localStorage.setItem(removedKey(userId), JSON.stringify(removed));
  state.list = sorted;
}

async function seal(book: Book, key: openpgp.PrivateKey) {
  return await openpgp.encrypt({ message: await openpgp.createMessage({ text: JSON.stringify(book) }), encryptionKeys: key.toPublic(), signingKeys: key, format: 'armored' }) as string;
}

async function open(armored: string, key: openpgp.PrivateKey): Promise<Book> {
  const { data } = await openpgp.decrypt({ message: await openpgp.readMessage({ armoredMessage: armored }), decryptionKeys: key, verificationKeys: key.toPublic(), expectSigned: true });
  const book = JSON.parse(data as string) as Book;
  if (book?.version !== 1 || !Array.isArray(book.contacts)) throw new Error('Carnet de contacts illisible.');
  return { version: 1, contacts: book.contacts, removed: book.removed ?? {} };
}

/** Union of both copies; a removal wins over an older addition. The device
 * copy wins on a fingerprint disagreement, which is reported. */
function merge(local: PgpContact[], remote: Book) {
  removed = { ...remote.removed, ...removed };
  for (const [address, at] of Object.entries(remote.removed)) removed[address] = Math.max(at, removed[address] ?? 0);
  const out = new Map<string, PgpContact>();
  const conflicts: string[] = [];
  for (const contact of [...remote.contacts, ...local]) {
    if ((removed[contact.address] ?? 0) >= (contact.addedAt ?? 0)) continue;
    const seen = out.get(contact.address);
    if (seen && seen.fingerprint !== contact.fingerprint) conflicts.push(contact.address);
    out.set(contact.address, seen && (seen.addedAt ?? 0) > (contact.addedAt ?? 0) ? seen : contact);
  }
  return { list: [...out.values()], conflicts };
}

const same = (a: PgpContact[], b: PgpContact[]) => JSON.stringify([...a].sort((x, y) => x.address.localeCompare(y.address))) === JSON.stringify([...b].sort((x, y) => x.address.localeCompare(y.address)));

/** Fetch, verify and merge the server copy, then upload the merged book. */
export async function syncContacts(userId: string, mailboxId: string, key: openpgp.PrivateKey): Promise<string[]> {
  state.error = '';
  try {
    const local = loadContacts(userId);
    const row = await readPgpContactBook(mailboxId);
    const remote = row ? await open(row.ciphertext, key) : { version: 1 as const, contacts: [], removed: {} };
    const { list, conflicts } = merge(local, remote);
    keep(userId, list);
    state.revision = row?.revision ?? 0;
    if (!row || !same(list, remote.contacts) || JSON.stringify(removed) !== JSON.stringify(remote.removed)) {
      state.revision = (await savePgpContactBook({ mailboxId, revision: state.revision, ciphertext: await seal({ version: 1, contacts: list, removed }, key) })).revision;
    }
    state.synced = true;
    return conflicts;
  } catch (cause) {
    state.synced = false;
    state.error = cause instanceof Error && /signature|signed/i.test(cause.message) ? 'La copie du carnet sur le serveur n’est pas signée par ta clé : elle est ignorée.' : 'Le carnet n’a pas pu être synchronisé ; la copie de cet appareil reste utilisée.';
    throw cause;
  }
}

/** Change the book on this device and on the server; one retry after a conflict. */
export async function updateContacts(userId: string, mailboxId: string, key: openpgp.PrivateKey | null, change: (list: PgpContact[]) => PgpContact[], removedAddress?: string) {
  if (removedAddress) removed[removedAddress] = Date.now();
  keep(userId, change(loadPgpContacts(localStorage, userId)));
  if (!key) { state.synced = false; return; }
  for (let attempt = 0; ; attempt++) {
    try {
      state.revision = (await savePgpContactBook({ mailboxId, revision: state.revision, ciphertext: await seal({ version: 1, contacts: state.list, removed }, key) })).revision;
      state.synced = true; state.error = ''; return;
    } catch (cause) {
      if (attempt > 0 || (cause as { status?: number })?.status !== 409) { state.synced = false; state.error = 'Enregistré sur cet appareil ; la copie du serveur n’a pas pu être mise à jour.'; throw cause; }
      await syncContacts(userId, mailboxId, key);
    }
  }
}
