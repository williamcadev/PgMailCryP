// SPDX-License-Identifier: Apache-2.0
/**
 * The mailbox key as the person keeps it: how it is protected, the backup
 * file, the backup test, confirmation of sensitive changes, rotation,
 * replacement and the revocation certificate. Everything runs in this tab;
 * the server only receives public keys and signatures.
 */
import * as openpgp from 'openpgp';
import { authClient } from '$lib/client/auth-client';
import { stepUpStatement, keyChangeStatement, type KeyChangeKind } from '$lib/shared/pgp-proof';

/**
 * Argon2id (RFC 9580) with 256 MiB and 3 passes: each passphrase guess
 * against a stolen backup costs that memory and time, unlike the iterated
 * SHA-256 of older files. OpenPGP requires AEAD protection with Argon2.
 * Older OpenPGP tools (GnuPG 2.4 and earlier) cannot open such a file; the
 * PgMailCryP webmail can.
 */
export const KEY_PROTECTION: Partial<openpgp.Config> = {
  s2kType: openpgp.enums.s2k.argon2,
  s2kArgon2Params: { passes: 3, parallelism: 4, memoryExponent: 18 },
  aeadProtect: true,
};

const PRIVATE_BEGIN = '-----BEGIN PGP PRIVATE KEY BLOCK-----';
const PRIVATE_END = '-----END PGP PRIVATE KEY BLOCK-----';
export const MAX_BACKUP_BYTES = 400_000;

/** Protect an opened key with the passphrase, using Argon2. */
export async function protectKey(key: openpgp.PrivateKey, passphrase: string): Promise<openpgp.PrivateKey> {
  if (passphrase.length < 12) throw new Error('La phrase de passe fait au moins 12 caractères.');
  return openpgp.encryptKey({ privateKey: key, passphrase, config: KEY_PROTECTION });
}

/** True when every secret part of this stored key uses Argon2. */
export function usesArgon2(key: openpgp.PrivateKey): boolean {
  return key.getKeys().every((part) => {
    const packet = part.keyPacket as { s2k?: { type?: string } | null; isDummy?: () => boolean };
    return packet.isDummy?.() || packet.s2k?.type === 'argon2';
  });
}

/** Every armored private key block of a backup file, current key first. */
export function splitPrivateKeys(text: string): string[] {
  const blocks: string[] = [];
  let at = text.indexOf(PRIVATE_BEGIN);
  while (at >= 0 && blocks.length < 20) {
    const end = text.indexOf(PRIVATE_END, at);
    if (end < 0) break;
    blocks.push(text.slice(at, end + PRIVATE_END.length) + '\n');
    at = text.indexOf(PRIVATE_BEGIN, end);
  }
  return blocks;
}

/** One file: the current key, then the keys it replaced (older mail). */
export function backupText(currentArmored: string, retiredArmored: string[] = []): string {
  const header = retiredArmored.length ? `PgMailCryP : clé actuelle, puis ${retiredArmored.length} ancienne(s) clé(s) pour lire le courrier plus ancien.\n\n` : '';
  return header + [currentArmored, ...retiredArmored].map((item) => item.trim()).join('\n\n') + '\n';
}

export function downloadText(name: string, text: string, type = 'application/pgp-keys') {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement('a');
  link.href = url; link.download = name; link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export type BackupCheck = {
  ok: boolean; fingerprint: string | null; argon2: boolean; retired: number;
  currentSubkey: boolean; problem?: string;
};

/**
 * Open a backup file with its passphrase, without sending anything, and say
 * whether it would let this person sign in and read their mail.
 */
export async function testBackup(file: File, passphrase: string, published: { fingerprint: string; publicKeyArmored: string }): Promise<BackupCheck> {
  const fail = (problem: string, partial: Partial<BackupCheck> = {}): BackupCheck => ({ ok: false, fingerprint: null, argon2: false, retired: 0, currentSubkey: false, problem, ...partial });
  if (file.size > MAX_BACKUP_BYTES) return fail('Fichier trop volumineux pour une sauvegarde de clé.');
  const blocks = splitPrivateKeys(await file.text());
  if (!blocks.length) return fail('Ce fichier ne contient aucune clé privée OpenPGP.');
  let current: openpgp.PrivateKey;
  try { current = await openpgp.readPrivateKey({ armoredKey: blocks[0] }); } catch { return fail('Clé illisible : fichier abîmé ou incomplet.'); }
  const fingerprint = current.getFingerprint().toUpperCase();
  if (fingerprint !== published.fingerprint.toUpperCase()) return fail('Ce fichier contient une autre clé que celle publiée pour ta boîte.', { fingerprint });
  const argon2 = usesArgon2(current);
  let opened: openpgp.PrivateKey;
  try { opened = current.isDecrypted() ? current : await openpgp.decryptKey({ privateKey: current, passphrase }); }
  catch { return fail('Phrase de passe incorrecte pour ce fichier.', { fingerprint, argon2 }); }
  if (current.isDecrypted()) return fail('Ce fichier n’est pas protégé par une phrase de passe.', { fingerprint });
  // The file must hold the private part of the encryption subkey published now.
  const publishedKey = await openpgp.readKey({ armoredKey: published.publicKeyArmored });
  const encryption = await publishedKey.getEncryptionKey().catch(() => null);
  const currentSubkey = !!encryption && opened.getKeys().some((part) => part.getKeyID().equals(encryption.getKeyID()) && part.isDecrypted());
  let retired = 0;
  for (const block of blocks.slice(1)) {
    try { await openpgp.decryptKey({ privateKey: await openpgp.readPrivateKey({ armoredKey: block }), passphrase }); retired++; }
    catch { return fail('Une ancienne clé du fichier ne s’ouvre pas avec cette phrase de passe.', { fingerprint, argon2 }); }
  }
  if (!currentSubkey) return fail('Sauvegarde ancienne : elle ne contient pas ta sous-clé de chiffrement actuelle. Télécharge une nouvelle sauvegarde.', { fingerprint, argon2, retired });
  return { ok: true, fingerprint, argon2, retired, currentSubkey };
}

/** Confirm with the key before a sensitive change (ten minutes, this session only). */
export async function stepUp(key: openpgp.PrivateKey): Promise<void> {
  if (!key.isDecrypted()) throw new Error('Ouvre ta clé pour confirmer.');
  const challenge = await authClient.$fetch<{ challengeId: string; challenge: string; session: string; account: string }>('/pgp/step-up/challenge', { method: 'POST' });
  if (challenge.error || !challenge.data) throw new Error(challenge.error?.message ?? 'Confirmation impossible pour le moment.');
  const { challengeId, session, account } = challenge.data;
  const text = stepUpStatement({ origin: window.location.origin, account, session, challenge: challenge.data.challenge });
  const signature = await openpgp.sign({ message: await openpgp.createMessage({ text }), signingKeys: key, detached: true, format: 'armored' }) as string;
  const result = await authClient.$fetch('/pgp/step-up', { method: 'POST', body: { challengeId, signature } });
  if (result.error) throw new Error(result.error.message ?? 'La confirmation avec ta clé a échoué.');
}

/** True for the server's "confirm with your key first" refusal. */
export function needsStepUp(error: unknown): boolean {
  const value = error as { code?: string; body?: { code?: string; message?: string }; error?: { code?: string }; message?: string } | null;
  return value?.code === 'STEP_UP_REQUIRED' || value?.body?.code === 'STEP_UP_REQUIRED' || value?.error?.code === 'STEP_UP_REQUIRED'
    || /Confirme avec ta clé OpenPGP/.test(value?.message ?? value?.body?.message ?? '');
}

/**
 * Ed25519/X25519 in the v4 encoding every current OpenPGP client reads
 * (GnuPG 2.2–2.4 refuses the RFC 9580 algorithms 27/25 that type 'curve25519'
 * produces): external correspondents must be able to encrypt to the key
 * they find through WKD or Autocrypt.
 */
// Frozen, and always spread: openpgp.js adds fields to the options it receives.
/** RFC 9580 algorithms (Ed25519, X25519, Ed448, X448, or a v6 key): GnuPG 2.4
 * and most mail software cannot encrypt to them yet. */
export async function usesRfc9580(armoredPublicKey: string): Promise<boolean> {
  const key = await openpgp.readKey({ armoredKey: armoredPublicKey });
  const modern = new Set(['ed25519', 'x25519', 'ed448', 'x448']);
  return key.keyPacket.version === 6 || [key, ...key.getSubkeys()].some((part) => modern.has(String(part.getAlgorithmInfo().algorithm)));
}

export const NEW_KEY_TYPE = Object.freeze({ type: 'ecc', curve: 'curve25519Legacy' } as const);

/** New encryption subkey, old one revoked but kept to read older mail. Same fingerprint. */
export async function rotateEncryptionSubkey(key: openpgp.PrivateKey): Promise<openpgp.PrivateKey> {
  if (!key.isDecrypted()) throw new Error('Ouvre ta clé pour la faire tourner.');
  const copy = await openpgp.readPrivateKey({ armoredKey: key.armor() });
  const previous = await copy.getEncryptionKey();
  const rotated = await copy.addSubkey({ ...NEW_KEY_TYPE });
  const index = rotated.subkeys.findIndex((subkey) => subkey.getKeyID().equals(previous.getKeyID()));
  if (index >= 0) rotated.subkeys[index] = await rotated.subkeys[index].revoke(rotated.keyPacket as openpgp.SecretKeyPacket, { flag: openpgp.enums.reasonForRevocation.keySuperseded, string: 'Rotation' });
  return rotated;
}

/** A new primary key for the same address, and the old key revoked. */
export async function replacementKey(key: openpgp.PrivateKey, address: string) {
  if (!key.isDecrypted()) throw new Error('Ouvre ta clé pour la remplacer.');
  const { privateKey } = await openpgp.generateKey({ ...NEW_KEY_TYPE, userIDs: [{ email: address }], format: 'object' });
  const { publicKey: revoked } = await openpgp.revokeKey({ key, reasonForRevocation: { flag: openpgp.enums.reasonForRevocation.keyCompromised, string: 'Remplacée' }, format: 'object' });
  return { next: privateKey, revokedPublicArmored: revoked.armor() };
}

/** Lets a lost or stolen key be retired later, without the key or a session. */
export async function revocationCertificate(key: openpgp.PrivateKey): Promise<string> {
  if (!key.isDecrypted()) throw new Error('Ouvre ta clé pour créer le certificat.');
  const { publicKey } = await openpgp.revokeKey({ key, reasonForRevocation: { flag: openpgp.enums.reasonForRevocation.keyCompromised, string: 'Clé perdue ou volée' }, format: 'object' });
  const packets = new openpgp.PacketList<openpgp.SignaturePacket>();
  packets.push(publicKey.revocationSignatures[0]);
  return openpgp.armor(openpgp.enums.armor.publicKey, packets.write(), undefined, undefined, 'Certificat de revocation PgMailCryP');
}

export async function signKeyChange(signers: openpgp.PrivateKey[], value: { account: string; kind: KeyChangeKind; from: string; to: string; challenge: string }) {
  const text = keyChangeStatement({ origin: window.location.origin, ...value });
  return Promise.all(signers.map(async (signer) => openpgp.sign({ message: await openpgp.createMessage({ text }), signingKeys: signer, detached: true, format: 'armored' }) as Promise<string>));
}
