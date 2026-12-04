// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest';
import * as openpgp from 'openpgp';
import * as schema from '@doota/db/schema';
import { makeDb } from './mail-db';
import { autocryptHeader, minimalPublicKey, wkdHash } from '@doota/mail-core/autocrypt';
import { wkdFiles, wkdVersion } from '@doota/mail-core/wkd-export';
import { buildPgpWire } from '@doota/mail-core/pgp-wire';
import { rotateEncryptionSubkey, revocationCertificate } from '$lib/client/pgp-keyring';

const ADDRESS = 'k7q2m9xd4p@example.test';
const key = async (email = ADDRESS) => (await openpgp.generateKey({ type: 'curve25519', userIDs: [{ name: 'Pseudo privé', email }, { email: 'other@else.test' }], format: 'object' })).privateKey;

describe('Autocrypt', () => {
  it('advertises only the address user ID and the valid subkeys', async () => {
    const rotated = await rotateEncryptionSubkey(await key());
    const bytes = await minimalPublicKey(rotated.toPublic().armor(), ADDRESS);
    const parsed = await openpgp.readKey({ binaryKey: bytes! });
    expect(parsed.getUserIDs()).toEqual(['Pseudo privé <k7q2m9xd4p@example.test>']);
    expect(parsed.subkeys).toHaveLength(1);
    expect(parsed.isPrivate()).toBe(false);
  });
  it('never advertises a revoked key or a key without the address', async () => {
    const own = await key();
    const { publicKey } = await openpgp.revokeKey({ key: own, format: 'object' });
    expect(await autocryptHeader(publicKey.armor(), ADDRESS)).toBeNull();
    expect(await autocryptHeader((await key('x@y.test')).toPublic().armor(), ADDRESS)).toBeNull();
  });
  it('produces a folded header the wire builder accepts', async () => {
    const header = (await autocryptHeader((await key()).toPublic().armor(), ADDRESS))!;
    expect(header.split('\r\n').every((line) => line.length < 78)).toBe(true);
    const ciphertext = await openpgp.encrypt({ message: await openpgp.createMessage({ text: 'x' }), encryptionKeys: (await key()).toPublic() });
    const raw = new TextDecoder().decode(buildPgpWire({ from: ADDRESS, to: ['a@b.test'], messageId: '<id@example.test>', ciphertext, autocrypt: header }));
    expect(raw).toContain('Autocrypt: addr=k7q2m9xd4p@example.test; prefer-encrypt=mutual; keydata=\r\n ');
    expect(() => buildPgpWire({ from: ADDRESS, to: ['a@b.test'], messageId: '<id@example.test>', ciphertext, autocrypt: 'addr=x\r\nBcc: evil@x.test' })).toThrow();
  });
});

describe('Web Key Directory', () => {
  it('hashes local parts like the draft test vector', async () => {
    expect(await wkdHash('Joe.Doe')).toBe('iy9q119eutrkn8s1mk4r39qejnbu3n5q');
  });
  it('publishes active personal keys, then serves a revoked one as revoked', async () => {
    const db: any = await makeDb();
    const own = await key();
    await db.insert(schema.organization).values({ id: 'org', name: 'example.test', slug: 'org', domain: 'example.test', status: 'active', createdAt: new Date() });
    await db.insert(schema.mailbox).values({ id: 'box', orgId: 'org', localPart: 'k7q2m9xd4p', address: ADDRESS, isPersonal: true, searchIndexed: false });
    await db.insert(schema.mailbox).values({ id: 'svc', orgId: 'org', localPart: 'postmaster', address: 'postmaster@example.test', isPersonal: true, isService: true, searchIndexed: false });
    await db.insert(schema.mailboxPgpKey).values({ mailboxId: 'box', publicKeyArmored: own.toPublic().armor(), fingerprint: own.getFingerprint().toUpperCase() });
    await db.insert(schema.mailboxPgpKey).values({ mailboxId: 'svc', publicKeyArmored: (await key('postmaster@example.test')).toPublic().armor(), fingerprint: 'X' });
    const before = await wkdVersion(db);
    const files = await wkdFiles(db, 'example.test');
    const path = `.well-known/openpgpkey/example.test/hu/${await wkdHash('k7q2m9xd4p')}`;
    expect([...files.keys()].sort()).toEqual(['.well-known/openpgpkey/example.test/policy', path].sort());
    expect((await openpgp.readKey({ binaryKey: files.get(path)! })).getFingerprint()).toBe(own.getFingerprint());
    const revoked = await openpgp.revokeKey({ key: own, revocationCertificate: await revocationCertificate(own), format: 'object' });
    await db.update(schema.mailboxPgpKey).set({ publicKeyArmored: revoked.publicKey.armor(), revokedAt: new Date(), updatedAt: new Date(Date.now() + 1) });
    expect(await wkdVersion(db)).not.toBe(before);
    expect(await (await openpgp.readKey({ binaryKey: (await wkdFiles(db, 'example.test')).get(path)! })).isRevoked()).toBe(true);
  });
});
