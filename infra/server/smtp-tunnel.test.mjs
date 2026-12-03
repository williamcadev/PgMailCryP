// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { smtpTunnelPlan, validateSmtpTunnel, applySmtpTunnel } from './smtp-tunnel.mjs';
const profile = { version: 1, role: 'edge', publicIPv4: '203.0.113.2', publicInterface: 'eth0', edgeAddress: '10.253.25.1', originAddress: '10.253.25.2', port: 51820, peerPublicKey: Buffer.alloc(32, 1).toString('base64') };

test('SMTP tunnel accepts only bounded network values, separate peer addresses and public keys', () => {
  assert.deepEqual(validateSmtpTunnel(profile), profile);
  for (const change of [{ role: 'public' }, { version: 0 }, { port: 25 }, { port: 65536 }, { port: '51820' }, { publicInterface: 'eth0"; drop' }, { publicInterface: 'lo' }, { publicInterface: 'pgsmtp0' }, { originAddress: profile.edgeAddress }, { originAddress: '203.0.113.4' }, { edgeAddress: '::1' }, { publicIPv4: '192.168.1.2' }, { publicIPv4: '100.64.1.2' }, { peerPublicKey: Buffer.alloc(32).toString('base64') }, { peerPublicKey: 'bad' }, { privateKey: 'secret' }, { privateKeyFile: '/tmp/secret' }, { webAccess: {} }]) assert.throws(() => validateSmtpTunnel({ ...profile, ...change }));
});

test('edge DNAT preserves incoming source, SNAT is limited to outgoing SMTP, and forwarding excludes webmail', () => {
  const plan = smtpTunnelPlan(profile);
  assert.equal(plan.allowedIPs, `${profile.originAddress}/32`);
  assert.match(plan.nft, /ip daddr 203\.0\.113\.2 tcp dport 25 dnat to 10\.253\.25\.2:25/);
  assert.match(plan.nft, /ip saddr 10\.253\.25\.2 tcp dport 25 snat to 203\.0\.113\.2/);
  assert.doesNotMatch(plan.nft, /masquerade|8443|8787|443|flush ruleset/);
  assert.match(plan.nft, /iifname "pgsmtp0" drop/);
  assert.match(plan.nft, /oifname "pgsmtp0" drop/);
  assert.ok(plan.routes.some((args) => args.includes('unreachable')));
  assert.equal(plan.endpoint, undefined, 'edge learns the residential dynamic endpoint');
});

test('origin policy routes only SMTP and its replies, with a persistent IPv4/IPv6 kill switch', () => {
  const plan = smtpTunnelPlan({ ...profile, role: 'origin' });
  assert.equal(plan.endpoint, '203.0.113.2:51820');
  assert.equal(plan.persistentKeepalive, 25);
  assert.equal(plan.allowedIPs, '0.0.0.0/0', 'incoming SMTP keeps the actual remote source');
  assert.match(plan.nft, /tcp dport 25 oifname != "pgsmtp0" oifname != "lo" reject/);
  assert.match(plan.nft, /ip saddr 10\.253\.25\.2 oifname != "pgsmtp0" oifname != "lo" reject/);
  assert.match(plan.nft, /iifname "pgsmtp0" drop/);
  assert.ok(plan.routes.every((args) => args.includes('51825')));
  assert.ok(plan.routes.some((args) => args.includes('unreachable')));
  assert.deepEqual(plan.rules.map((rule) => rule.priority), [11825, 11826]);
  assert.equal(plan.rules[1].dport, 25);
  assert.equal(plan.requiredSysctls['net.ipv4.ip_forward'], undefined);
});

test('origin cannot be applied accidentally in the main network namespace', async () => {
  await assert.rejects(applySmtpTunnel({ ...profile, role: 'origin' }, '/nonexistent'), /namespace|Linux root/);
});
