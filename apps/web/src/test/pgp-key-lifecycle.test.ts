// SPDX-License-Identifier: Apache-2.0
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { eq } from 'drizzle-orm';
import * as openpgp from 'openpgp';
import * as schema from '@doota/db/schema';
import { makeDb } from './mail-db';
import { setRequestEvent } from './stubs/app-server';
import { applyKeyChange, keyChangeChallenge, keyHistory, publishRevocation } from '$lib/server/pgp-keys';
import { keyChangeStatement, stepUpStatement } from '$lib/shared/pgp-proof';
import { hasFreshStepUp, SENSITIVE_PATHS } from '$lib/server/auth/pgp-sign-in';
import { CHALLENGE_LIMIT, FAILURE_LIMIT, clearAttempts, countAttempt, limitReached } from '$lib/server/auth/account-limits';
import { backupText, protectKey, replacementKey, revocationCertificate, rotateEncryptionSubkey, splitPrivateKeys, testBackup, usesArgon2 } from '$lib/client/pgp-keyring';

const ORIGIN = 'http://pgmailcryp.test';
const ADDRESS = 'k7q2m9xd4p@example.test';
let db: any, values: Map<string, { identifier: string; value: string; expiresAt: Date }>;

function adapter() {
  return {
    createVerificationValue: vi.fn(async (value: any) => { values.set(value.identifier, value); return value; }),
    consumeVerificationValue: vi.fn(async (identifier: string) => { const found = values.get(identifier); values.delete(identifier); return found ?? null; }),
    findVerificationValue: vi.fn(async (identifier: string) => values.get(identifier) ?? null),
    updateVerificationByIdentifier: vi.fn(async (identifier: string, data: { value: string }) => { const found = values.get(identifier); if (found) values.set(identifier, { ...found, ...data }); }),
    deleteVerificationByIdentifier: vi.fn(async (identifier: string) => { values.delete(identifier); }),
  };
}

async function sign(key: openpgp.PrivateKey, text: string) {
  return await openpgp.sign({ message: await openpgp.createMessage({ text }), signingKeys: key, detached: true, format: 'armored' }) as string;
}

async function seed() {
  const { privateKey } = await openpgp.generateKey({ type: 'curve25519', userIDs: [{ email: ADDRESS }], format: 'object' });
  await db.insert(schema.organization).values({ id: 'org', name: 'example.test', slug: 'org', domain: 'example.test', status: 'active', createdAt: new Date() });
  await db.insert(schema.user).values({ id: 'user', email: ADDRESS, name: 'Alice', role: 'member' });
  await db.insert(schema.mailbox).values({ id: 'box', orgId: 'org', localPart: 'k7q2m9xd4p', address: ADDRESS, isPersonal: true, searchIndexed: false });
  await db.insert(schema.mailboxPgpKey).values({ mailboxId: 'box', publicKeyArmored: privateKey.toPublic().armor(), fingerprint: privateKey.getFingerprint().toUpperCase() });
  return privateKey;
}

beforeEach(async () => {
  db = await makeDb(); values = new Map();
  setRequestEvent({ locals: { db, auth: { $context: Promise.resolve({ internalAdapter: adapter() }) } }, platform: { env: {} }, request: new Request(`${ORIGIN}/`, { headers: { origin: ORIGIN } }) });
});
afterEach(() => { setRequestEvent(undefined); vi.restoreAllMocks(); });

describe('key rotation and replacement', () => {
  it('rotates the encryption subkey under the same fingerprint, signed by the current key', async () => {
    const key = await seed();
    const rotated = await rotateEncryptionSubkey(key);
    const { challenge } = await keyChangeChallenge('user', 'box');
    const fingerprint = key.getFingerprint().toUpperCase();
    const text = keyChangeStatement({ origin: ORIGIN, account: ADDRESS, kind: 'rotate', from: fingerprint, to: fingerprint, challenge });
    const result = await applyKeyChange(db, { userId: 'user', mailboxId: 'box', address: ADDRESS, origin: ORIGIN, kind: 'rotate', publicKeyArmored: rotated.toPublic().armor(), currentSignature: await sign(key, text) });
    expect(result.fingerprint).toBe(fingerprint);
    const row = await db.query.mailboxPgpKey.findFirst({ where: eq(schema.mailboxPgpKey.mailboxId, 'box') });
    const published = await openpgp.readKey({ armoredKey: row.publicKeyArmored });
    expect((await published.getEncryptionKey()).getKeyID().equals((await rotated.getEncryptionKey()).getKeyID())).toBe(true);
    expect(await keyHistory(db, 'box')).toMatchObject([{ fingerprint, reason: 'rotated' }]);
    // Mail encrypted to the old subkey stays readable with the rotated key.
    const old = await openpgp.encrypt({ message: await openpgp.createMessage({ text: 'ancien' }), encryptionKeys: key.toPublic() });
    expect((await openpgp.decrypt({ message: await openpgp.readMessage({ armoredMessage: old }), decryptionKeys: rotated })).data).toBe('ancien');
  });

  it('refuses a change without a valid signature, a reused challenge or the same subkey', async () => {
    const key = await seed();
    const { privateKey: stranger } = await openpgp.generateKey({ type: 'curve25519', userIDs: [{ email: ADDRESS }], format: 'object' });
    const fingerprint = key.getFingerprint().toUpperCase();
    let { challenge } = await keyChangeChallenge('user', 'box');
    const statement = keyChangeStatement({ origin: ORIGIN, account: ADDRESS, kind: 'rotate', from: fingerprint, to: fingerprint, challenge });
    const rotated = await rotateEncryptionSubkey(key);
    await expect(applyKeyChange(db, { userId: 'user', mailboxId: 'box', address: ADDRESS, origin: ORIGIN, kind: 'rotate', publicKeyArmored: rotated.toPublic().armor(), currentSignature: await sign(stranger, statement) })).rejects.toMatchObject({ status: 400 });
    await expect(applyKeyChange(db, { userId: 'user', mailboxId: 'box', address: ADDRESS, origin: ORIGIN, kind: 'rotate', publicKeyArmored: rotated.toPublic().armor(), currentSignature: await sign(key, statement) })).rejects.toMatchObject({ status: 410 });
    ({ challenge } = await keyChangeChallenge('user', 'box'));
    const same = keyChangeStatement({ origin: ORIGIN, account: ADDRESS, kind: 'rotate', from: fingerprint, to: fingerprint, challenge });
    await expect(applyKeyChange(db, { userId: 'user', mailboxId: 'box', address: ADDRESS, origin: ORIGIN, kind: 'rotate', publicKeyArmored: key.toPublic().armor(), currentSignature: await sign(key, same) })).rejects.toMatchObject({ status: 400 });
    expect(await keyHistory(db, 'box')).toEqual([]);
  });

  it('replaces a compromised key only with the old key revoked and both signatures', async () => {
    const key = await seed();
    const { next, revokedPublicArmored } = await replacementKey(key, ADDRESS);
    // Readable by GnuPG 2.2–2.4: EdDSA/ECDH (22/18), not the RFC 9580 algorithms 27/25.
    expect(next.getAlgorithmInfo().algorithm).toBe('eddsaLegacy');
    expect((await next.getEncryptionKey()).getAlgorithmInfo().algorithm).toBe('ecdh');
    const from = key.getFingerprint().toUpperCase(), to = next.getFingerprint().toUpperCase();
    let { challenge } = await keyChangeChallenge('user', 'box');
    let text = keyChangeStatement({ origin: ORIGIN, account: ADDRESS, kind: 'replace', from, to, challenge });
    await expect(applyKeyChange(db, { userId: 'user', mailboxId: 'box', address: ADDRESS, origin: ORIGIN, kind: 'replace', publicKeyArmored: next.toPublic().armor(), revokedKeyArmored: key.toPublic().armor(), currentSignature: await sign(key, text), newSignature: await sign(next, text) })).rejects.toMatchObject({ status: 400 });
    ({ challenge } = await keyChangeChallenge('user', 'box'));
    text = keyChangeStatement({ origin: ORIGIN, account: ADDRESS, kind: 'replace', from, to, challenge });
    const result = await applyKeyChange(db, { userId: 'user', mailboxId: 'box', address: ADDRESS, origin: ORIGIN, kind: 'replace', publicKeyArmored: next.toPublic().armor(), revokedKeyArmored: revokedPublicArmored, currentSignature: await sign(key, text), newSignature: await sign(next, text) });
    expect(result).toEqual({ fingerprint: to, previous: from });
    const history = await db.query.mailboxPgpKeyHistory.findMany();
    expect(history).toMatchObject([{ fingerprint: from, reason: 'replaced' }]);
    expect(await (await openpgp.readKey({ armoredKey: history[0].publicKeyArmored })).isRevoked()).toBe(true);
  });

  it('retires a lost key from its revocation certificate, without a session, and stops mail and sign-in', async () => {
    const key = await seed();
    const certificate = await revocationCertificate(key);
    const { privateKey: other } = await openpgp.generateKey({ type: 'curve25519', userIDs: [{ email: ADDRESS }], format: 'object' });
    await expect(publishRevocation(db, ADDRESS, await revocationCertificate(other))).rejects.toMatchObject({ status: 400 });
    await expect(publishRevocation(db, 'nobody@example.test', certificate)).rejects.toMatchObject({ status: 400 });
    expect(await publishRevocation(db, ADDRESS, certificate)).toMatchObject({ revoked: true });
    const row = await db.query.mailboxPgpKey.findFirst();
    expect(row.revokedAt).toBeInstanceOf(Date);
    expect(await (await openpgp.readKey({ armoredKey: row.publicKeyArmored })).isRevoked()).toBe(true);
    expect(await keyHistory(db, 'box')).toMatchObject([{ reason: 'revoked' }]);
    await expect(keyChangeChallenge('user', 'box').then(() => applyKeyChange(db, { userId: 'user', mailboxId: 'box', address: ADDRESS, origin: ORIGIN, kind: 'rotate', publicKeyArmored: key.toPublic().armor(), currentSignature: 'x' }))).rejects.toMatchObject({ status: 409 });
  });
});

describe('confirmation with the key', () => {
  it('covers every endpoint that weakens or changes account protection', () => {
    for (const path of ['/two-factor/disable', '/two-factor/generate-backup-codes', '/two-factor/enable', '/passkey/generate-register-options', '/passkey/verify-registration', '/passkey/delete-passkey']) expect(SENSITIVE_PATHS).toContain(path);
  });
  it('is valid only for its session and until it expires', async () => {
    await db.insert(schema.verification).values({ id: 'v1', identifier: 'pgp-step-up:session-a', value: 'user', expiresAt: new Date(Date.now() + 60_000), createdAt: new Date(), updatedAt: new Date() });
    await db.insert(schema.verification).values({ id: 'v2', identifier: 'pgp-step-up:session-b', value: 'user', expiresAt: new Date(Date.now() - 1), createdAt: new Date(), updatedAt: new Date() });
    expect(await hasFreshStepUp(db, 'session-a')).toBe(true);
    expect(await hasFreshStepUp(db, 'session-b')).toBe(false);
    expect(await hasFreshStepUp(db, 'session-c')).toBe(false);
  });
  it('binds the signed text to origin, account and session', () => {
    const text = stepUpStatement({ origin: ORIGIN, account: ADDRESS, session: 's1', challenge: 'c1' });
    expect(text).toContain(`origin: ${ORIGIN}`); expect(text).toContain('session: s1');
    expect(text).not.toBe(stepUpStatement({ origin: ORIGIN, account: ADDRESS, session: 's2', challenge: 'c1' }));
  });
});

describe('attempts counted per account', () => {
  it('locks one identifier without touching another, and clears on success', async () => {
    const store = adapter();
    for (let i = 0; i < FAILURE_LIMIT.max; i++) await countAttempt(store, FAILURE_LIMIT, 'a@example.test');
    expect(await limitReached(store, FAILURE_LIMIT, 'A@example.test')).toBe(true);
    expect(await limitReached(store, FAILURE_LIMIT, 'b@example.test')).toBe(false);
    await clearAttempts(store, FAILURE_LIMIT, 'a@example.test');
    expect(await limitReached(store, FAILURE_LIMIT, 'a@example.test')).toBe(false);
    expect(await countAttempt(store, CHALLENGE_LIMIT, 'a@example.test')).toBe(1);
  });
  it('starts a new window once the previous one expired', async () => {
    const store = adapter();
    await countAttempt(store, FAILURE_LIMIT, 'a@example.test');
    const record = values.get('pgp-limit:failure:a@example.test')!;
    values.set(record.identifier, { ...record, value: '99', expiresAt: new Date(Date.now() - 1) });
    expect(await limitReached(store, FAILURE_LIMIT, 'a@example.test')).toBe(false);
    expect(await countAttempt(store, FAILURE_LIMIT, 'a@example.test')).toBe(1);
  });
});

describe('backup file', () => {
  it('protects keys with Argon2 and tests a file without sending it', async () => {
    const { privateKey } = await openpgp.generateKey({ type: 'curve25519', userIDs: [{ email: ADDRESS }], format: 'object' });
    const { privateKey: older } = await openpgp.generateKey({ type: 'curve25519', userIDs: [{ email: ADDRESS }], format: 'object' });
    const current = await protectKey(privateKey, 'une phrase de passe longue');
    expect(usesArgon2(current)).toBe(true);
    const legacy = await openpgp.encryptKey({ privateKey, passphrase: 'une phrase de passe longue' });
    expect(usesArgon2(legacy)).toBe(false);
    const text = backupText(current.armor(), [(await protectKey(older, 'une phrase de passe longue')).armor()]);
    expect(splitPrivateKeys(text)).toHaveLength(2);
    const published = { fingerprint: privateKey.getFingerprint(), publicKeyArmored: privateKey.toPublic().armor() };
    const file = (value: string) => new File([value], 'backup.asc');
    expect(await testBackup(file(text), 'une phrase de passe longue', published)).toMatchObject({ ok: true, argon2: true, retired: 1 });
    expect(await testBackup(file(text), 'mauvaise phrase de passe', published)).toMatchObject({ ok: false, problem: expect.stringContaining('incorrecte') });
    expect(await testBackup(file('rien'), 'x', published)).toMatchObject({ ok: false });
    // After a rotation an old file lacks the new encryption subkey.
    const rotated = await rotateEncryptionSubkey(privateKey);
    expect(await testBackup(file(text), 'une phrase de passe longue', { fingerprint: rotated.getFingerprint(), publicKeyArmored: rotated.toPublic().armor() })).toMatchObject({ ok: false, problem: expect.stringContaining('ancienne') });
  }, 60_000);
});
