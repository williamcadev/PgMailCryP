// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { cloudflare, publishChallenge, removeChallenge } from './acme-dns.mjs';

const zone = 'a'.repeat(32), record = 'b'.repeat(32), value = 'x'.repeat(43);
function fakeApi() {
  const calls = [];
  const api = async (method, path, body) => {
    calls.push({ method, path, body });
    if (method === 'GET') return path === '/zones?name=example.test' ? [{ id: zone }] : [];
    if (method === 'POST') return { id: record };
    return { id: record };
  };
  return { api, calls };
}

test('publishes one TXT record in the enclosing zone, waits for public DNS, then removes exactly it', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'acme-')), pendingDir = join(dir, 'pending');
  try {
    const { api, calls } = fakeApi();
    let lookups = 0;
    const resolveTxt = async (name) => { assert.equal(name, '_acme-challenge.mail.example.test'); return ++lookups < 2 ? [] : [[value]]; };
    assert.deepEqual(await publishChallenge({ api, domain: 'mail.example.test', value, pendingDir, resolveTxt, wait: 1, settle: 0 }), { visible: true });
    assert.deepEqual(calls.map((c) => `${c.method} ${c.path}`), ['GET /zones?name=mail.example.test', 'GET /zones?name=example.test', `POST /zones/${zone}/dns_records`]);
    assert.deepEqual({ ...calls[2].body, comment: undefined }, { type: 'TXT', name: '_acme-challenge.mail.example.test', content: value, ttl: 60, comment: undefined });
    assert.deepEqual(await removeChallenge({ api, domain: 'mail.example.test', value, pendingDir }), { removed: true });
    assert.equal(calls.at(-1).path, `/zones/${zone}/dns_records/${record}`); assert.equal(calls.at(-1).method, 'DELETE');
    assert.deepEqual(await readdir(pendingDir), []);
    assert.deepEqual(await removeChallenge({ api, domain: 'mail.example.test', value, pendingDir }), { removed: false });
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('refuses unexpected certbot input and API paths outside DNS records', async () => {
  const { api } = fakeApi();
  for (const [domain, v] of [['example.test', 'short'], ['bad domain', value], ['example.test', `${value.slice(1)}"`]]) {
    await assert.rejects(publishChallenge({ api, domain, value: v, pendingDir: '/nonexistent' }), /Unexpected/);
  }
  const client = cloudflare('t'.repeat(40), async () => { throw new Error('must not be called'); });
  await assert.rejects(client('DELETE', `/zones/${zone}`), /outside DNS records/);
  await assert.rejects(client('GET', '/accounts'), /outside DNS records/);
  const refused = cloudflare('t'.repeat(40), async () => Response.json({ success: false }, { status: 403 }));
  await assert.rejects(refused('GET', '/zones?name=example.test'), /refused \(HTTP 403\)/);
});
