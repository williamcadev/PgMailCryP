// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, writeFile, chmod, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { internetDnsPlan } from './internet-profile.mjs';
import { cloudflareClient, stagedRecords, inspectCloudflareDns, publishStagedCloudflareDns, readCloudflareToken } from './cloudflare-dns.mjs';
const zoneId = 'a'.repeat(32);
const profile = { version: 1, domain: 'example.test', webOrigin: 'https://mail.example.test', smtpHostname: 'smtp.example.test', dkimSelector: 'pgmailcryp-rsa-1', publicIPv4: '203.0.113.10', outbound: { mode: 'direct' }, cloudflare: { zoneId } };
const publicKey = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
const plan = internetDnsPlan(profile, publicKey);
function fixture(initial = []) {
  const records = structuredClone(initial), writes = [];
  const api = async (path, body) => {
    if (body) {
      assert.equal(path, `/zones/${zoneId}/dns_records/batch`); writes.push(structuredClone(body));
      for (const record of body.posts) records.push({ ...record, id: String(records.length) });
      return { success: true, result: {} };
    }
    if (path === `/zones/${zoneId}`) return { success: true, result: { id: zoneId, name: profile.domain, status: 'active' } };
    return { success: true, result: records, result_info: { total_pages: 1 } };
  };
  return { records, writes, api };
}

test('Cloudflare publication creates only reviewed staged records, verifies API state and is idempotent', async () => {
  const cloudflare = fixture();
  const review = await inspectCloudflareDns(profile, plan, cloudflare.api);
  assert.equal(review.changes.length, 3); assert.ok(review.changes.every((item) => item.action === 'create'));
  const result = await publishStagedCloudflareDns(profile, plan, cloudflare.api, review.reviewHash);
  assert.equal(result.status, 'staged-dns-api-verified'); assert.equal(result.mailActivation, 'withheld');
  assert.equal(result.authoritativeDnsVerification, 'still-required');
  assert.deepEqual(Object.keys(cloudflare.writes[0]), ['posts']);
  assert.ok(cloudflare.records.every((record) => record.type !== 'MX' && !record.content.startsWith('v=spf1')));
  const next = await inspectCloudflareDns(profile, plan, cloudflare.api);
  const again = await publishStagedCloudflareDns(profile, plan, cloudflare.api, next.reviewHash);
  assert.equal(again.created, 0); assert.equal(cloudflare.writes.length, 1);
});

test('a stale review, existing SPF/MX unrelated to staging, and conflicting CNAME cannot overwrite records', async () => {
  const cloudflare = fixture([{ type: 'MX', name: profile.domain, content: 'existing.provider.example', ttl: 300, priority: 10, id: 'existing-mx' }, { type: 'TXT', name: profile.domain, content: 'v=spf1 include:provider.example -all', ttl: 300, id: 'existing-spf' }]);
  const original = structuredClone(cloudflare.records);
  const review = await inspectCloudflareDns(profile, plan, cloudflare.api);
  cloudflare.records.push({ type: 'CNAME', name: profile.smtpHostname, content: 'existing.provider.example', proxied: true, ttl: 300, id: 'conflict' });
  await assert.rejects(publishStagedCloudflareDns(profile, plan, cloudflare.api, review.reviewHash), /changed/);
  const conflict = await inspectCloudflareDns(profile, plan, cloudflare.api);
  await assert.rejects(publishStagedCloudflareDns(profile, plan, cloudflare.api, conflict.reviewHash), /conflicts/);
  assert.equal(cloudflare.writes.length, 0); assert.deepEqual(cloudflare.records.slice(0, 2), original);
});

test('long quoted TXT chunks are compared as a single DNS value', async () => {
  const records = stagedRecords(profile, plan).map((record, index) => ({ ...record, id: String(index) }));
  for (const record of records) if (record.type === 'TXT') record.content = `"${record.content.slice(0, 100)}" "${record.content.slice(100)}"`;
  const review = await inspectCloudflareDns(profile, plan, fixture(records).api);
  assert.ok(review.changes.every((item) => item.action === 'keep'));
});

test('cross-zone data, SMTP proxying and withheld MX activation are refused before API writes', async () => {
  const bad = (record) => ({ ...plan, records: [...plan.records, record] });
  assert.throws(() => stagedRecords(profile, bad({ type: 'TXT', name: 'outside.example', content: 'x', ttl: 300 })), /unsupported/);
  assert.throws(() => stagedRecords(profile, bad({ type: 'MX', name: profile.domain, content: profile.smtpHostname, ttl: 300 })), /unsupported/);
  assert.throws(() => stagedRecords(profile, { ...plan, records: plan.records.map((record) => record.type === 'A' ? { ...record, proxied: true } : record) }), /proxied/);
  const api = async () => ({ success: true, result: { id: zoneId, name: 'another.test', status: 'active' } });
  await assert.rejects(inspectCloudflareDns(profile, plan, api), /another domain/);
});

test('pagination checks all pages before accepting a review', async () => {
  const calls = [];
  const api = async (path) => {
    calls.push(path);
    if (path === `/zones/${zoneId}`) return { result: { id: zoneId, name: profile.domain, status: 'active' } };
    return { result: path.endsWith('page=2') ? [{ type: 'A', name: profile.smtpHostname, content: '203.0.113.20', proxied: false, ttl: 300, id: 'late-conflict' }] : [], result_info: { total_pages: 2 } };
  };
  assert.equal((await inspectCloudflareDns(profile, plan, api)).status, 'conflicts-require-review');
  assert.equal(calls.length, 3);
});

test('tokens stay in private files and HTTP errors never echo response secrets', async () => {
  const root = await mkdtemp(join(tmpdir(), 'pgmailcryp-cloudflare-'));
  try {
    const path = join(root, 'token'), secret = 'test_token_'.repeat(4);
    await writeFile(path, secret, { mode: 0o600 }); assert.equal(await readCloudflareToken(path), secret);
    await chmod(path, 0o644); await assert.rejects(readCloudflareToken(path), /private/);
    const client = cloudflareClient(secret, async (url, options) => {
      assert.ok(url.startsWith('https://api.cloudflare.com/client/v4/zones/'));
      assert.equal(options.redirect, 'error'); assert.equal(options.headers.authorization, `Bearer ${secret}`);
      return { ok: false, status: 403, json: async () => ({ error: secret }) };
    });
    await assert.rejects(client(`/zones/${zoneId}`), (error) => error.message.includes('403') && !error.message.includes(secret));
    await assert.rejects(client('/accounts/another-account'), /outside/);
    const timeout = cloudflareClient(secret, async () => { throw Error(secret); });
    await assert.rejects(timeout(`/zones/${zoneId}/dns_records/batch`, { posts: [] }), (error) => error.message.includes('unknown') && !error.message.includes(secret));
  } finally { await rm(root, { recursive: true, force: true }); }
});
