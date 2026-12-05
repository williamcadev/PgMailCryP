// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { applyDns, diffRecords, planDns } from './dns.mjs';

const ZONE = 'a'.repeat(32), IP = '192.0.2.10';
async function fixture() {
  const state = await mkdtemp(join(tmpdir(), 'dns-'));
  await mkdir(join(state, 'smtp-receive')); await mkdir(join(state, 'smtp-send'));
  await writeFile(join(state, 'installation.json'), JSON.stringify({ wkd: { enabled: true, host: 'openpgpkey.example.test', mtaSts: { id: '42' } } }));
  await writeFile(join(state, 'smtp-receive', 'config.json'), JSON.stringify({ profile: { domain: 'example.test', publicIPv4: IP, cloudflare: { zoneId: ZONE } } }));
  await writeFile(join(state, 'smtp-send', 'dns.json'), JSON.stringify({ records: [
    { type: 'TXT', name: 'sel._domainkey.example.test', content: 'v=DKIM1; k=rsa; p=AAAA' },
    { type: 'TXT', name: '_dmarc.example.test', content: 'v=DMARC1; p=none' },
    { type: 'A', name: 'smtp.example.test', content: IP, proxied: false },
    { type: 'TXT', name: 'example.test', content: `v=spf1 ip4:${IP} -all` },
    { type: 'MX', name: 'example.test', content: 'smtp.example.test', priority: 10 },
  ] }));
  return state;
}
function cloudflare(records) {
  const writes = [];
  const api = async (path, body) => {
    if (body) {
      writes.push(body);
      for (const item of body.patches) Object.assign(records.find((r) => r.id === item.id), item);
      for (const item of body.posts) records.push({ id: `new${records.length}`, ...item });
      return { success: true };
    }
    if (path === `/zones/${ZONE}`) return { result: { name: 'example.test', status: 'active' } };
    return { result: records, result_info: { total_pages: 1 } };
  };
  return { api, writes };
}

test('plan keeps the published DMARC policy and shows creates and updates', async () => {
  const state = await fixture();
  const { api } = cloudflare([
    { id: '1', type: 'TXT', name: '_dmarc.example.test', content: '"v=DMARC1; p=quarantine"' },
    { id: '2', type: 'TXT', name: 'example.test', content: 'v=spf1 ip4:198.51.100.1 -all' },
    { id: '3', type: 'TXT', name: 'example.test', content: 'google-site-verification=x' },
    { id: '4', type: 'MX', name: 'example.test', content: 'smtp.example.test', priority: 10 },
  ]);
  const plan = await planDns({ state, api });
  const by = Object.fromEntries(plan.changes.map((item) => [`${item.record.type} ${item.record.name}`, item]));
  assert.equal(by['TXT _dmarc.example.test'].action, 'keep');
  assert.equal(by['TXT example.test'].action, 'update');
  assert.equal(by['MX example.test'].action, 'keep');
  assert.equal(by['A openpgpkey.example.test'].action, 'create');
  assert.equal(by['TXT _mta-sts.example.test'].record.content, 'v=STSv1; id=42');
  // Asking for reject is the only way the policy changes.
  const reject = await planDns({ state, api, dmarc: 'reject' });
  assert.equal(reject.changes.find((item) => item.record.name === '_dmarc.example.test').action, 'update');
});

test('apply refuses a stale review and writes only after the exact plan', async () => {
  const state = await fixture();
  const records = [{ id: '2', type: 'TXT', name: 'example.test', content: 'v=spf1 ip4:198.51.100.1 -all' }];
  const { api, writes } = cloudflare(records);
  const plan = await planDns({ state, api });
  await assert.rejects(applyDns({ state, api, reviewHash: 'f'.repeat(64) }), /changed since the plan/);
  assert.equal(writes.length, 0);
  const result = await applyDns({ state, api, reviewHash: plan.reviewHash, verify: async () => ({ verified: true, resolvers: 2 }) });
  assert.equal(result.updated, 1);
  assert.equal(result.created, 7);
  assert.equal((await planDns({ state, api })).changes.every((item) => item.action === 'keep'), true);
});

test('a CNAME or two SPF records are conflicts left to a person', () => {
  const spf = { type: 'TXT', name: 'example.test', content: 'v=spf1 -all', ttl: 3600 };
  assert.equal(diffRecords([spf], [{ id: 'a', ...spf }, { id: 'b', ...spf, content: 'v=spf1 mx -all' }])[0].action, 'conflict');
  const a = { type: 'A', name: 'mta-sts.example.test', content: IP, proxied: false };
  assert.equal(diffRecords([a], [{ id: 'c', type: 'CNAME', name: 'mta-sts.example.test', content: 'elsewhere.test' }])[0].action, 'conflict');
  // A proxied A record is not the same: the key directory needs the real IP.
  assert.equal(diffRecords([a], [{ id: 'd', ...a, proxied: true }])[0].action, 'update');
});
