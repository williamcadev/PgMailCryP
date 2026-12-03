// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inboundPlan, verifyPublicSmtpCertificate, configureStalwartInbound } from './stalwart-inbound.mjs';
import { prepareTls } from './tls.mjs';

const profile = { version: 1, domain: 'example.test', webOrigin: 'https://mail.example.test', smtpHostname: 'smtp.example.test', dkimSelector: 'test-1', publicIPv4: '203.0.113.10', outbound: { mode: 'direct' } };
const tunnel = { version: 1, role: 'origin', publicIPv4: profile.publicIPv4, port: 51820, edgeAddress: '10.253.25.1', originAddress: '10.253.25.2', peerPublicKey: Buffer.alloc(32, 1).toString('base64') };

test('inbound listener requires the matching private origin, explicit TLS and a local-domain recipient gate', () => {
  const plan = inboundPlan(profile, tunnel);
  assert.deepEqual(plan.listener.bind, { '10.253.25.2:25': true });
  assert.equal(plan.listener.useTls, true);
  assert.equal(plan.listener.implicitTls, false);
  assert.match(plan.mail.isSenderAllowed.else, /local_port != 25 \|\| is_tls/);
  assert.equal(plan.auth.saslMechanisms.else, '[]');
  assert.match(plan.auth.saslMechanisms.match['0'].if, /1587/);
  assert.match(plan.rcpt.allowRelaying.else, /local_port == 25 && rcpt_domain == 'example.test'/);
  assert.throws(() => inboundPlan(profile, { ...tunnel, publicIPv4: '203.0.113.11' }), /matching/);
  assert.throws(() => inboundPlan({ ...profile, publicIPv6: '2001:db8::1' }, tunnel), /IPv4/);
  assert.throws(() => inboundPlan(profile, { ...tunnel, role: 'edge', publicInterface: 'eth0' }), /origin|matching/);
});

test('a locally valid self-signed certificate cannot enable publicly trusted SMTP', async () => {
  const root = await mkdtemp(join(tmpdir(), 'pgmailcryp-smtp-trust-'));
  try {
    await prepareTls({ directory: root, mode: 'local', origin: 'https://localhost' });
    const cert = await readFile(join(root, 'tls/server.crt')), key = await readFile(join(root, 'tls/server.key'));
    await assert.rejects(verifyPublicSmtpCertificate(cert, key, 'localhost'), /publicly trusted/);
    await assert.rejects(configureStalwartInbound({ profile, tunnel, ingressToken: 'short' }), /preflight/);
  } finally { await rm(root, { recursive: true, force: true }); }
});
