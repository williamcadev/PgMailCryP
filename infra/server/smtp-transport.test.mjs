// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { execFile, execFileSync } from 'node:child_process';
import { promisify } from 'node:util';
import { access, chmod, mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { renderLocalInstall } from '../local/render.mjs';
import { inboundPlan } from './stalwart-inbound.mjs';
import { askSmtpTransport, ensureOriginKey, resolveSmtpTransport, validateSmtpTransport, vpsBundle, vpsProfiles, wireguardPublicKey, writeVpsBundle } from './smtp-transport.mjs';

const vpsPublicKey = Buffer.alloc(32, 3).toString('base64');
const settings = { publicIPv4: '203.0.113.2', publicInterface: 'ens3', vpsPublicKey };
const profiles = (originPublicKey = Buffer.alloc(32, 4).toString('base64')) => vpsProfiles({ ...settings, originPublicKey });
const direct = { mode: 'direct', bindIPv4: '192.168.1.20' };

test('transport selection keeps the installed choice and never mixes two paths', () => {
  const tunnel = profiles().origin;
  assert.deepEqual(resolveSmtpTransport({}), { smtpTransport: { mode: 'local' }, smtpTunnel: undefined });
  const legacy = { smtpTunnel: tunnel }; // Installed before smtpTransport existed.
  assert.deepEqual(resolveSmtpTransport({ previous: legacy }), { smtpTransport: { mode: 'vps' }, smtpTunnel: tunnel });
  assert.equal(resolveSmtpTransport({ previous: legacy, requested: direct }).smtpTunnel, undefined);
  assert.deepEqual(resolveSmtpTransport({ previous: { smtpTransport: direct }, requested: { mode: 'direct' } }).smtpTransport, direct);
  assert.throws(() => resolveSmtpTransport({ requested: direct, smtpTunnel: tunnel }), /cannot be combined/);
  assert.throws(() => resolveSmtpTransport({ requested: { mode: 'vps' } }), /requires/);
  for (const bindIPv4 of [undefined, '0.0.0.0', '127.0.0.1', '224.0.0.1', '::1', 'host']) assert.throws(() => validateSmtpTransport({ mode: 'direct', bindIPv4 }), /IPv4/);
  assert.throws(() => validateSmtpTransport({ mode: 'cloudflare' }), /Choose/);
});

test('WireGuard public keys match independently generated X25519 pairs', () => {
  const { privateKey, publicKey } = generateKeyPairSync('x25519');
  const base64 = (value) => Buffer.from(value, 'base64url').toString('base64');
  assert.equal(wireguardPublicKey(base64(privateKey.export({ format: 'jwk' }).d)), base64(publicKey.export({ format: 'jwk' }).x));
  assert.throws(() => wireguardPublicKey('bad'), /Invalid/);
});

test('VPS files contain public keys only and match the two peers', async () => {
  const state = await mkdtemp(join(tmpdir(), 'pgmailcryp-vps-'));
  try {
    const originPublicKey = await ensureOriginKey(state);
    const secret = (await readFile(join(state, 'network/smtp.key'), 'utf8')).trim();
    assert.equal(await ensureOriginKey(state), originPublicKey, 'reruns keep the same identity');
    const { origin, edge } = profiles(originPublicKey);
    assert.equal(origin.peerPublicKey, vpsPublicKey);
    assert.equal(edge.peerPublicKey, originPublicKey);
    const folder = await writeVpsBundle(state, edge, { sshPort: 2222 });
    await writeVpsBundle(state, edge, { sshPort: 2222 });
    const files = await vpsBundle(edge, { sshPort: 2222 });
    for (const name of Object.keys(files)) {
      assert.equal(await readFile(join(folder, name), 'utf8'), files[name]);
      assert.equal((await stat(join(folder, name))).mode & 0o777, 0o600);
      assert.ok(!files[name].includes(secret));
    }
    assert.deepEqual(JSON.parse(files['smtp-tunnel.json']), edge);
    assert.match(files['edge-firewall.nft'], /tcp dport 2222 accept/);
    assert.doesNotMatch(files['edge-firewall.nft'], /flush ruleset|dport (25|443|8443) /);
    execFileSync('sh', ['-n', join(folder, 'install.sh')]);
    assert.throws(() => vpsProfiles({ ...settings, vpsPublicKey: originPublicKey, originPublicKey }), /different/);
    assert.throws(() => vpsProfiles({ ...settings, publicInterface: 'x; reboot', originPublicKey }), /interface/);
    await assert.rejects(vpsBundle(origin), /edge profile/);
    await assert.rejects(vpsBundle(edge, { sshPort: Number('bad') }), /SSH port/);
    await chmod(join(state, 'network/smtp.key'), 0o644);
    await assert.rejects(ensureOriginKey(state), /private/);
  } finally { await rm(state, { recursive: true, force: true }); }
});

test('interactive choice refuses direct mode when outgoing port 25 is not open', async () => {
  const run = async (status, replies) => {
    const said = [];
    const result = await askSmtpTransport({ ask: async () => replies.shift(), say: (text) => said.push(text), probe: async () => ({ status }), defaultBind: direct.bindIPv4 });
    assert.equal(replies.length, 0);
    return { result, said: said.join('\n') };
  };
  assert.deepEqual((await run('open', ['1', ''])).result, direct);
  assert.deepEqual((await run('open', ['', 'x', '3'])).result, { mode: 'local' });
  const blocked = await run('filtered', ['1', '2', settings.publicIPv4, settings.publicInterface, vpsPublicKey]);
  assert.deepEqual(blocked.result, { mode: 'vps', vps: settings });
  assert.match(blocked.said, /BLOQUÉ/);
  assert.deepEqual((await run('unknown', ['1', '3'])).result, { mode: 'local' });
});

test('rendering publishes port 25 on one address in direct mode and never in VPS mode', async () => {
  const output = await mkdtemp(join(tmpdir(), 'pgmailcryp-direct-'));
  const compose = async () => JSON.parse(await readFile(join(output, 'compose.json'), 'utf8'));
  try {
    await renderLocalInstall({ output, domain: 'example.test', https: true, smtpTransport: direct });
    assert.deepEqual((await renderLocalInstall({ output, domain: 'example.test' })).smtpTransport, direct);
    const first = await compose();
    assert.deepEqual(first.services.network.ports.filter((port) => !port.startsWith('127.0.0.1:')), ['192.168.1.20:25:25']);
    assert.equal(first.services.tunnel, undefined);
    const { origin } = profiles(await ensureOriginKey(output));
    await renderLocalInstall({ output, domain: 'example.test', smtpTunnel: origin });
    const second = await compose();
    assert.ok(second.services.network.ports.every((port) => port.startsWith('127.0.0.1:')));
    assert.ok(second.services.tunnel);
    const back = await renderLocalInstall({ output, domain: 'example.test', smtpTransport: direct });
    assert.equal(back.smtpTunnel, undefined);
    assert.equal((await compose()).services.tunnel, undefined);
    await access(join(output, 'network/smtp.key'));
    await assert.rejects(renderLocalInstall({ output: join(output, 'http'), domain: 'example.test', smtpTransport: direct }), /HTTPS/);
  } finally { await rm(output, { recursive: true, force: true }); }
});

test('direct receipt keeps exactly the same TLS, recipient and relay gates', () => {
  const profile = { version: 1, domain: 'example.test', webOrigin: 'https://mail.example.test', smtpHostname: 'smtp.example.test', dkimSelector: 'test-1', publicIPv4: '203.0.113.2', outbound: { mode: 'direct' } };
  const { listener: a, ...directRules } = inboundPlan(profile, direct), { listener: b, ...vpsRules } = inboundPlan(profile, profiles().origin);
  assert.deepEqual(directRules, vpsRules);
  assert.deepEqual(a.bind, { '0.0.0.0:25': true });
  assert.deepEqual({ ...a, bind: null }, { ...b, bind: null });
  assert.throws(() => inboundPlan({ ...profile, publicIPv4: null }, direct), /public IPv4/);
  assert.throws(() => inboundPlan(profile, undefined));
});

test('installer rejects incomplete Internet choices before creating any state', async () => {
  const root = await mkdtemp(join(tmpdir(), 'pgmailcryp-args-')), state = join(root, 'state');
  const installer = fileURLToPath(new URL('../local/install.mjs', import.meta.url));
  const base = ['--domain', 'example.test', '--state', state];
  const vps = ['--https', '--smtp-mode', 'vps', '--vps-ip', '203.0.113.2', '--vps-interface', 'ens3'];
  try {
    for (const [args, message] of [
      [['--smtp-mode', 'other'], /Choose --smtp-mode/],
      [['--smtp-mode', 'direct', '--smtp-bind', '192.0.2.1'], /requires HTTPS/],
      [['--https', '--smtp-mode', 'direct'], /IPv4 address of this server/],
      [['--https', '--smtp-mode', 'direct', '--smtp-bind', '192.0.2.1'], /not an address of this server/],
      [['--https', '--smtp-mode', 'vps'], /VPS transport requires/],
      [['--vps-ip', '203.0.113.2'], /require --smtp-mode vps/],
      [vps, /peer public key/],
      [[...vps, '--vps-public-key', vpsPublicKey, '--vps-ssh-port', 'bad'], /SSH port/],
    ]) {
      await assert.rejects(promisify(execFile)(process.execPath, [installer, ...base, ...args]), (error) => message.test(error.stderr), args.join(' '));
      await assert.rejects(access(state), { code: 'ENOENT' });
    }
  } finally { await rm(root, { recursive: true, force: true }); }
});
