// SPDX-License-Identifier: Apache-2.0
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import * as openpgp from 'openpgp';
import { eq } from 'drizzle-orm';
import * as schema from '@doota/db/schema';
import { invalidateDomainCache } from '@doota/db/org-domains';
import { makeDb } from './mail-db';
import { handleStalwartRecipient } from '$lib/server/stalwart-recipient';

let db: any, publicKey: string, fingerprint: string;
const token = 'private-recipient-hook-token';
const payload = (...addresses: string[]) => ({ context: { stage: 'rcpt', protocol: { version: 1 } }, envelope: { from: { address: '' }, to: addresses.map(address => ({ address })) } });
function request(body: unknown = payload('owner@example.test'), secret = token) {
  return new Request('http://localhost/ingress/stalwart/recipient', { method: 'POST', headers: { authorization: `Bearer ${secret}`, 'content-type': 'application/json' }, body: JSON.stringify(body) });
}
const handle = (req = request()) => handleStalwartRecipient(req, { db, domain: 'example.test', token });
const decision = async (...addresses: string[]) => (await handle(request(payload(...addresses)))).json();
beforeAll(async () => {
  const pair = await openpgp.generateKey({ type: 'curve25519', userIDs: [{ email: 'owner@example.test' }] });
  publicKey = pair.publicKey;
  fingerprint = (await openpgp.readKey({ armoredKey: publicKey })).getFingerprint().toUpperCase();
});
beforeEach(async () => {
  db = await makeDb(); invalidateDomainCache();
  await db.insert(schema.organization).values({ id: 'org', name: 'Org', slug: 'org', domain: 'example.test', status: 'active', createdAt: new Date() });
  await db.insert(schema.orgMailSettings).values({ orgId: 'org', subaddressingEnabled: true });
  await db.insert(schema.mailbox).values([
    { id: 'owner', orgId: 'org', localPart: 'owner', address: 'owner@example.test', isPersonal: true },
    { id: 'unready', orgId: 'org', localPart: 'unready', address: 'unready@example.test', isPersonal: true },
    { id: 'shared', orgId: 'org', localPart: 'shared', address: 'shared@example.test', isPersonal: false },
    { id: 'service', orgId: 'org', localPart: 'service', address: 'service@example.test', isPersonal: true, isService: true },
  ]);
  await db.insert(schema.mailboxPgpKey).values({ mailboxId: 'owner', publicKeyArmored: publicKey, fingerprint });
  await db.insert(schema.alias).values({ id: 'alias', orgId: 'org', mailboxId: 'owner', address: 'alias@example.test' });
});

describe('Stalwart RCPT hook', () => {
  it('accepts active sealed personal mailboxes, aliases and configured plus addresses without storage writes', async () => {
    for (const address of ['OWNER@example.test', 'owner+tag@example.test', 'alias@example.test']) expect(await decision(address)).toEqual({ action: 'accept' });
    expect(await db.$count(schema.pgpInboxMessage)).toBe(0);
    const response = await handle(); expect(response.headers.get('cache-control')).toBe('no-store');
  });
  it('checks the current RCPT command and never authorizes a foreign relay recipient', async () => {
    expect(await decision('owner@example.test', 'other@external.test')).toMatchObject({ response: { status: 550 } });
    expect(await decision('other@external.test', 'owner@example.test')).toEqual({ action: 'accept' });
    for (const address of ['unknown@example.test', 'shared@example.test', 'service@example.test']) expect(await decision(address)).toMatchObject({ response: { status: 550 } });
  });
  it('observes mailbox, alias and organization deactivation on the next command, including cached routing', async () => {
    expect(await decision('owner@example.test')).toEqual({ action: 'accept' });
    await db.update(schema.alias).set({ isEnabled: false });
    expect(await decision('alias@example.test')).toMatchObject({ response: { status: 550 } });
    await db.update(schema.mailbox).set({ isActive: false }).where(eq(schema.mailbox.id, 'owner'));
    expect(await decision('owner@example.test')).toMatchObject({ response: { status: 550 } });
    await db.update(schema.mailbox).set({ isActive: true }).where(eq(schema.mailbox.id, 'owner'));
    await db.update(schema.organization).set({ status: 'suspended' });
    expect(await decision('owner@example.test')).toMatchObject({ response: { status: 550 } });
  });
  it('defers missing, invalid and mismatched keys rather than accepting plaintext delivery', async () => {
    expect(await decision('unready@example.test')).toMatchObject({ response: { status: 451 } });
    await db.update(schema.mailboxPgpKey).set({ fingerprint: '0'.repeat(40) });
    expect(await decision('owner@example.test')).toMatchObject({ response: { status: 451 } });
    await db.update(schema.mailboxPgpKey).set({ publicKeyArmored: 'not a key', fingerprint });
    expect(await decision('owner@example.test')).toMatchObject({ response: { status: 451 } });
  });
  it('authenticates before reading payloads or querying mailbox data', async () => {
    expect((await handleStalwartRecipient(request(), { db, domain: 'example.test' })).status).toBe(503);
    const query = vi.spyOn(db.query.mailbox, 'findFirst');
    const req = request({}, 'wrong'); const read = vi.spyOn(req.body!, 'getReader');
    expect((await handle(req)).status).toBe(401); expect(read).not.toHaveBeenCalled(); expect(query).not.toHaveBeenCalled();
    expect((await handle(new Request('http://localhost', { headers: { authorization: `Bearer ${token}` } }))).status).toBe(405);
  });
  it('bounds chunked payloads without trusting Content-Length and rejects DATA or unsupported protocol requests', async () => {
    for (const invalid of [{}, { ...payload('owner@example.test'), message: { contents: 'must not be sent here' } }, { ...payload('owner@example.test'), context: { stage: 'data', protocol: { version: 1 } } }, { ...payload('owner@example.test'), context: { stage: 'rcpt', protocol: { version: 2 } } }, payload(), payload(...Array(51).fill('owner@example.test'))]) expect((await handle(request(invalid))).status).toBe(400);
    const body = new ReadableStream({ start(controller) { controller.enqueue(new Uint8Array(16 * 1024)); controller.enqueue(new Uint8Array(17 * 1024)); controller.close(); } });
    const req = new Request('http://localhost', { method: 'POST', headers: { authorization: `Bearer ${token}` }, body, duplex: 'half' } as RequestInit);
    expect((await handle(req)).status).toBe(413);
  });
  it('returns a sanitized temporary SMTP failure when the database cannot answer', async () => {
    vi.spyOn(db.query.mailbox, 'findFirst').mockRejectedValueOnce(new Error('private sqlite diagnostic'));
    const response = await handle(); expect(response.status).toBe(200);
    const body = await response.json(); expect(body).toMatchObject({ response: { status: 451 } });
    expect(JSON.stringify(body)).not.toContain('private');
  });
});
