// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, readFile, chmod } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { ensureDkimKey, validateInternetProfile, internetDnsPlan, internetOutboundPlan } from './internet-profile.mjs';
const base = { version: 1, domain: 'example.test', webOrigin: 'https://mail.example.test', smtpHostname: 'smtp.example.test', dkimSelector: 'pgmailcryp-rsa-1', publicIPv4: '203.0.113.10', outbound: { mode: 'direct' } };
const publicKey = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64');

test('Internet plans separate Cloudflare web/mail hosts and withhold MX activation', () => {
  const plan = internetDnsPlan(base, publicKey);
  assert.equal(plan.status, 'draft-not-published');
  assert.ok(!plan.records.some((record) => record.type === 'MX'));
  assert.equal(plan.records.find((record) => record.type === 'A').proxied, false);
  assert.equal(plan.mailActivation.mx.content, base.smtpHostname);
  assert.equal(plan.mailActivation.spf.content, 'v=spf1 ip4:203.0.113.10 -all');
  assert.ok(plan.records.find((record) => record.name.startsWith('pgmailcryp-rsa-1._domainkey.')).content.includes(publicKey));
  assert.throws(() => validateInternetProfile({ ...base, smtpHostname: 'mail.example.test' }), /separate/);
  assert.throws(() => validateInternetProfile({ ...base, domain: "example.test' || true" }), /hostname/);
  assert.throws(() => validateInternetProfile({ ...base, publicIPv4: '192.168.1.64' }), /private/);
  assert.throws(() => validateInternetProfile({ ...base, publicIPv4: '100.64.0.1' }), /private/);
  assert.throws(() => validateInternetProfile({ ...base, publicIPv6: '::1' }), /IPv6/);
  assert.throws(() => validateInternetProfile({ ...base, publicIPv6: 'fd00::1' }), /IPv6/);
  assert.throws(() => validateInternetProfile({ ...base, webOrigin: 'http://mail.example.test' }), /HTTPS/);
});

test('direct and relay routing preserve local ingress and never select an invalid-TLS fallback', () => {
  const direct = internetOutboundPlan(base);
  assert.equal(direct.route.ipLookupStrategy, 'v4Only');
  assert.equal(direct.strategy.route.match['0'].then, "'pgmailcryp-ingress'");
  assert.equal(direct.tlsStrategy.startTls, 'require');
  assert.equal(direct.tlsStrategy.allowInvalidCerts, false);
  assert.ok(!JSON.stringify(direct.strategy).includes('invalid-tls'));
  const profile = { ...base, outbound: { mode: 'relay', relay: { host: 'smtp.provider.example', port: 587, tls: 'starttls', username: 'account', passwordFile: '/etc/stalwart/relay-secret' } } };
  const relay = internetOutboundPlan(profile);
  assert.equal(relay.route.implicitTls, false);
  assert.equal(relay.route.auth['@type'], 'Basic');
  assert.equal(relay.route.auth.secret['@type'], 'File');
  assert.equal(relay.tlsStrategy.dane, 'disable');
  assert.equal(internetDnsPlan(profile, publicKey).mailActivation.spf, null, 'relay SPF must come from its operator');
  assert.throws(() => validateInternetProfile({ ...profile, outbound: { mode: 'relay', relay: { ...profile.outbound.relay, password: 'DO_NOT_EMBED' } } }), /embed/);
});

test('DKIM installation key remains private and stable across repeated preparation', async () => {
  const root = await mkdtemp(join(tmpdir(), 'pgmailcryp-dkim-'));
  try {
    const path = join(root, 'dkim', 'rsa.key');
    const first = await ensureDkimKey(path), privateKey = await readFile(path, 'utf8');
    assert.equal(await ensureDkimKey(path), first);
    assert.ok(!JSON.stringify(internetDnsPlan(base, first)).includes(privateKey));
    await chmod(path, 0o644); await assert.rejects(ensureDkimKey(path), /private/);
  } finally { await rm(root, { recursive: true, force: true }); }
});
