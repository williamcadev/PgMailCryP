// SPDX-License-Identifier: Apache-2.0
import { beforeEach, describe, expect, it } from 'vitest';
import * as schema from '@doota/db/schema';
import { buildPgpWire } from '@doota/mail-core/pgp-wire';
import { inboundPlaintextPolicy, isPgpMimeMessage, withInboundPlaintext } from '@doota/mail-core/inbound-policy';
import { makeDb } from './mail-db';
import { handleStalwartContent } from '$lib/server/stalwart-content';

let db: any;
const token = 'private-content-hook-token';
const armored = '-----BEGIN PGP MESSAGE-----\n\nwcBMA0f\n-----END PGP MESSAGE-----';
function split(raw: string): { headers: [string, string][]; contents: string } {
  const at = raw.indexOf('\r\n\r\n');
  const head = raw.slice(0, at).replace(/\r\n[ \t]/g, (m) => `\u0000${m.slice(2)}`);
  const headers = head.split('\r\n').map((line) => { const i = line.indexOf(':'); return [line.slice(0, i), line.slice(i + 1).replace(/\u0000/g, '\r\n ')] as [string, string]; });
  return { headers, contents: raw.slice(at + 4) };
}
const pgpMime = () => split(new TextDecoder().decode(buildPgpWire({ from: 'a@remote.test', to: ['owner@example.test'], messageId: '<0123-abcd@remote.test>', ciphertext: armored })));
const plain = { headers: [['From', ' a@remote.test'], ['Content-Type', ' text/plain; charset=utf-8']] as [string, string][], contents: 'Bonjour' };
const inline = { headers: [['Content-Type', ' text/plain']] as [string, string][], contents: `${armored}\r\n` };
const body = (message: { headers: [string, string][]; contents: string }) => ({ context: { stage: 'data', protocol: { version: 1 } }, envelope: { from: { address: 'a@remote.test' }, to: [{ address: 'owner@example.test' }] }, message: { ...message, size: message.contents.length } });
const request = (payload: unknown, secret = token) => new Request('http://localhost/ingress/stalwart/content', { method: 'POST', headers: { authorization: `Bearer ${secret}`, 'content-type': 'application/json' }, body: JSON.stringify(payload) });
const handle = (req: Request) => handleStalwartContent(req, { db, domain: 'example.test', token });
const decide = async (message: { headers: [string, string][]; contents: string }) => (await handle(request(body(message)))).json();

beforeEach(async () => {
  db = await makeDb();
  await db.insert(schema.organization).values({ id: 'org', name: 'Org', slug: 'org', domain: 'example.test', status: 'active', createdAt: new Date(), metadata: JSON.stringify({ mode: 'bundled' }) });
});

describe('inbound plaintext policy', () => {
  it('refuses by default on PgMailCryP organizations and ignores other organizations', () => {
    expect(inboundPlaintextPolicy(JSON.stringify({ mode: 'bundled' }))).toBe('reject');
    expect(inboundPlaintextPolicy(withInboundPlaintext(JSON.stringify({ mode: 'bundled', memberSend: 'external' }), 'accept'))).toBe('accept');
    expect(JSON.parse(withInboundPlaintext(JSON.stringify({ mode: 'bundled', memberSend: 'external' }), 'accept')).memberSend).toBe('external');
    expect(inboundPlaintextPolicy(null)).toBeUndefined();
    expect(inboundPlaintextPolicy('{broken')).toBe('reject');
  });
  it('recognizes only a complete RFC 3156 envelope', () => {
    expect(isPgpMimeMessage(pgpMime().headers, pgpMime().contents)).toBe(true);
    expect(isPgpMimeMessage(plain.headers, plain.contents)).toBe(false);
    expect(isPgpMimeMessage(inline.headers, inline.contents)).toBe(false);
    const { headers, contents } = pgpMime();
    expect(isPgpMimeMessage(headers, contents.replace('-----BEGIN PGP MESSAGE-----', 'hello'))).toBe(false);
    expect(isPgpMimeMessage(headers.map(([n, v]) => [n, v.replace('pgp-encrypted', 'pkcs7-mime')] as [string, string]), contents)).toBe(false);
    expect(isPgpMimeMessage([...headers, ['Content-Type', ' text/plain']], contents)).toBe(false);
  });
});

describe('Stalwart DATA hook', () => {
  it('accepts PGP/MIME and refuses plaintext and inline armor with a permanent 5.7.1', async () => {
    expect(await decide(pgpMime())).toEqual({ action: 'accept' });
    for (const message of [plain, inline]) expect(await decide(message)).toEqual({ action: 'reject', response: { status: 550, enhanced_status: '5.7.1', message: 'Only OpenPGP (PGP/MIME) encrypted mail is accepted here' } });
  });
  it('follows the administrator setting on the next message', async () => {
    await db.update(schema.organization).set({ metadata: withInboundPlaintext(JSON.stringify({ mode: 'bundled' }), 'accept') });
    expect(await decide(plain)).toEqual({ action: 'accept' });
  });
  it('requires its token and a DATA payload; never answers an ambiguous success', async () => {
    expect((await handle(request(body(plain), 'wrong-token'))).status).toBe(401);
    for (const invalid of [{}, { ...body(plain), context: { stage: 'rcpt', protocol: { version: 1 } } }, { ...body(plain), message: { headers: 'x', contents: '' } }, { ...body(plain), message: { headers: [['a']], contents: '' } }]) expect((await handle(request(invalid))).status).toBe(400);
    expect((await handleStalwartContent(request(body(plain)), { db, domain: undefined, token })).status).toBe(503);
  });
  it('defers when the policy cannot be read', async () => {
    const broken = { query: { organization: { findFirst: async () => { throw new Error('db down'); } } } };
    expect(await (await handleStalwartContent(request(body(plain)), { db: broken as any, domain: 'example.test', token })).json()).toMatchObject({ response: { status: 451 } });
  });
});

describe('storage limits at DATA time', () => {
  const storage = (free: number, used: number) => ({ free: () => ({ bytes: free, percent: free > 2 * 1024 ** 3 ? 50 : 1 }), mailboxBytes: () => used });
  beforeEach(async () => {
    await db.insert(schema.mailbox).values({ id: 'box', orgId: 'org', localPart: 'owner', address: 'owner@example.test', isPersonal: true });
  });
  const decideWith = async (options: Record<string, unknown>) => (await handleStalwartContent(request(body(pgpMime())), { db, domain: 'example.test', token, ...options })).json();
  it('refuses temporarily on a full disk, so the sender retries', async () => {
    expect(await decideWith({ storage: storage(100 * 1024 ** 2, 0) })).toEqual({ action: 'reject', response: { status: 452, enhanced_status: '4.3.1', message: 'Insufficient system storage, try again later' } });
  });
  it('refuses temporarily when the recipient mailbox is over its quota', async () => {
    const quota = 10 * 1024 ** 2;
    expect(await decideWith({ storage: storage(50 * 1024 ** 3, quota), quota })).toMatchObject({ action: 'reject', response: { status: 452, enhanced_status: '4.2.2' } });
    expect(await decideWith({ storage: storage(50 * 1024 ** 3, 0), quota })).toEqual({ action: 'accept' });
  });
  it('a plaintext refusal stays permanent even when the disk is full', async () => {
    expect((await (await handleStalwartContent(request(body(plain)), { db, domain: 'example.test', token, storage: storage(0, 0) })).json() as { response: { status: number } }).response.status).toBe(550);
  });
});
