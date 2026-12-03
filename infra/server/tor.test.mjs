// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { request } from 'node:http';
import { chmod, mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createListeners } from '../../apps/server/src/listeners.mjs';
import { renderLocalInstall } from '../local/render.mjs';
import { addClient, base32, ensureOnion, listClients, onionAddress, revokeClient, verifyOnion } from './tor.mjs';
import { main as torAccess } from './tor-access.mjs';

async function folder(run) {
  const root = await mkdtemp(join(tmpdir(), 'pgt-')); // Short: Unix socket paths are limited.
  try { await run(root); } finally { await rm(root, { recursive: true, force: true }); }
}
const close = (servers) => Promise.all(servers.map((server) => new Promise((accept) => { server.close(accept); server.closeAllConnections(); })));
const ask = (options) => new Promise((accept, reject) => {
  const req = request({ agent: false, ...options }, (res) => { let body = ''; res.on('data', (chunk) => { body += chunk; }); res.on('end', () => accept({ status: res.statusCode, body })); });
  req.once('error', reject); req.end();
});

test('onion addresses follow the published Tor v3 format', () => {
  assert.equal(base32(Buffer.from('foobar')), 'MZXW6YTBOI');
  // Public example: the Tor Project's own v3 address.
  const known = '2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion';
  const letters = 'abcdefghijklmnopqrstuvwxyz234567';
  const bits = [...known.slice(0, 56)].map((letter) => letters.indexOf(letter).toString(2).padStart(5, '0')).join('');
  const bytes = Buffer.from(bits.match(/.{8}/g).map((byte) => parseInt(byte, 2)));
  assert.equal(onionAddress(bytes.subarray(0, 32)), known);
});

test('the onion identity is stable, private and never usable without its authorized client', () => folder(async (root) => {
  const first = await ensureOnion(root);
  assert.match(first.address, /^[a-z2-7]{56}\.onion$/);
  assert.match(first.accessKey, /^[A-Z2-7]{52}$/);
  assert.deepEqual(await ensureOnion(root), first);
  for (const name of ['service', 'service/authorized_clients', 'data', 'client']) assert.equal((await stat(join(root, 'tor', name))).mode & 0o777, 0o700);
  const secret = await readFile(join(root, 'tor', 'service', 'hs_ed25519_secret_key'));
  assert.deepEqual([secret.length, secret[32] & 7, secret[63] & 0xc0], [96, 0, 0x40]);
  // Archives drop empty directories; Tor's cache folder is safely recreated.
  await rm(join(root, 'tor', 'data'), { recursive: true });
  assert.deepEqual(await ensureOnion(root), first);
  const auth = join(root, 'tor', 'service', 'authorized_clients', 'owner.auth');
  const original = await readFile(auth, 'utf8');
  for (const value of ['', 'descriptor:x25519:' + 'A'.repeat(52)]) { await writeFile(auth, value); await assert.rejects(ensureOnion(root), /authorization/); }
  await writeFile(auth, original);
  await writeFile(join(root, 'tor', 'service', 'authorized_clients', 'other.auth'), original, { mode: 0o600 });
  await assert.rejects(ensureOnion(root), /authorization/);
  await rm(join(root, 'tor', 'service', 'authorized_clients'), { recursive: true });
  await assert.rejects(ensureOnion(root), /Incomplete/);
}));

test('each person gets a Tor key that can be revoked alone', () => folder(async (root) => {
  const owner = await ensureOnion(root);
  const alice = await addClient(root, 'alice'), bob = await addClient(root, 'bob');
  assert.match(alice.accessKey, /^[A-Z2-7]{52}$/);
  assert.notEqual(alice.accessKey, owner.accessKey);
  assert.equal((await stat(alice.accessKeyFile)).mode & 0o777, 0o600);
  assert.deepEqual(await ensureOnion(root), owner, 'the owner key and address never change');
  assert.deepEqual(await listClients(root), ['alice', 'bob']);
  for (const name of ['alice', 'owner', 'Alice', '../x', '', 'a'.repeat(33)]) await assert.rejects(addClient(root, name));
  await assert.rejects(revokeClient(root, 'owner'), /cannot be revoked/);
  await assert.rejects(revokeClient(root, 'carol'), /Unknown/);
  const { revokedKey } = await revokeClient(root, 'alice');
  assert.equal(revokedKey, alice.accessKey);
  assert.deepEqual(await listClients(root), ['bob']);
  assert.deepEqual((await readdir(join(root, 'tor', 'client'))).sort(), ['access-key.txt', 'bob.key']);
  // A key without its authorization, or the reverse, stops the installation.
  const authorized = join(root, 'tor', 'service', 'authorized_clients');
  const bobAuth = await readFile(join(authorized, 'bob.auth'));
  await rm(join(authorized, 'bob.auth'));
  await assert.rejects(ensureOnion(root), /authorization/);
  await writeFile(join(authorized, 'bob.auth'), bobAuth, { mode: 0o600 });
  await writeFile(join(root, 'tor', 'client', 'bob.key'), owner.accessKey + '\n', { mode: 0o600 });
  await assert.rejects(ensureOnion(root), /authorization/);
}));

test('the Tor access command restarts Tor and proves each change on the network', () => folder(async (root) => {
  await ensureOnion(root);
  await writeFile(join(root, 'installation.json'), JSON.stringify({ project: 'pgm-test', webAccess: { mode: 'tor-only' } }));
  const calls = [], lines = [];
  const options = { restart: async (state) => { calls.push(['restart', state]); }, verify: async (input) => { calls.push(['verify', input]); return { status: 'verified' }; }, log: (line) => lines.push(line) };
  const added = await torAccess(['add', 'alice', '--state', root], options);
  const key = (await readFile(added.accessKeyFile, 'utf8')).trim();
  assert.deepEqual(calls, [['restart', root], ['verify', { state: root, image: 'pgm-test:tor', accessKey: key }]]);
  assert.ok(!lines.join('\n').includes(key), 'the key is never printed');
  assert.deepEqual(await torAccess(['list', '--state', root], options), ['alice']);
  calls.length = 0;
  await torAccess(['revoke', 'alice', '--state', root], options);
  assert.deepEqual(calls, [['restart', root], ['verify', { state: root, image: 'pgm-test:tor', refusedKey: key }]]);
  assert.ok(!lines.join('\n').includes(key));
  await assert.rejects(torAccess(['add', '--state', root], options), /Usage/);
  await mkdir(join(root, '.maintenance-lock'));
  await assert.rejects(torAccess(['list', '--state', root], options), /in progress/);
  await rm(join(root, '.maintenance-lock'), { recursive: true });
  await writeFile(join(root, 'installation.json'), JSON.stringify({ project: 'pgm-test' }));
  await assert.rejects(torAccess(['list', '--state', root], options), /does not use Tor/);
}));

test('a readable onion key is refused', () => folder(async (root) => {
  await ensureOnion(root);
  await chmod(join(root, 'tor', 'service', 'hs_ed25519_secret_key'), 0o644);
  await assert.rejects(ensureOnion(root), /non-private/);
}));

test('Tor verification keeps the access key out of the result and flags a missing protection', () => folder(async (root) => {
  const { address, accessKey } = await ensureOnion(root);
  const run = (status) => async (image, input) => { assert.equal(image, 'test:tor'); assert.deepEqual(JSON.parse(input), { address, accessKey }); return JSON.stringify({ status }); };
  assert.deepEqual(await verifyOnion({ state: root, image: 'test:tor', run: run('verified') }), { status: 'verified' });
  await assert.rejects(verifyOnion({ state: root, image: 'test:tor', run: run('unreachable') }), (error) => error.unprotected === false);
  await assert.rejects(verifyOnion({ state: root, image: 'test:tor', run: run('not-protected') }), (error) => error.unprotected === true && !error.message.includes(accessKey));
  const revoked = 'A'.repeat(52);
  const check = async (image, input) => { assert.deepEqual(JSON.parse(input), { address, accessKey, refusedKey: revoked }); return JSON.stringify({ status: 'not-protected' }); };
  await assert.rejects(verifyOnion({ state: root, image: 'test:tor', run: check, refusedKey: revoked }), /revoked Tor key still reaches/);
}));

test('Tor mode serves webmail only on its Unix socket and keeps mail ingress local', () => folder(async (root) => {
  const seen = [];
  const listeners = createListeners((req, res) => { seen.push([req.url, req.headers['x-forwarded-for']]); res.end('webmail'); }, { webAccess: { mode: 'tor-only' }, trustLoopbackProxy: true });
  const socketPath = join(root, 'web.sock');
  try {
    await new Promise((accept) => listeners.http.listen(0, '127.0.0.1', accept));
    await new Promise((accept) => listeners.onion.listen(socketPath, accept));
    const tcp = { host: '127.0.0.1', port: listeners.http.address().port };
    for (const path of ['/login', '/setup?token=test', '/api/auth/get-session']) assert.equal((await ask({ ...tcp, path, headers: { 'x-forwarded-for': '10.0.0.1', host: 'test.onion' } })).status, 403);
    assert.equal((await ask({ ...tcp, path: '/healthz' })).status, 200);
    for (const path of ['/ingress/stalwart', '/ingress/stalwart/recipient', '/ingress/stalwart?x=1', '//ingress/stalwart', '/%69ngress/stalwart', '/x/../ingress/stalwart', 'http://other.invalid/ingress/stalwart', '/%']) {
      assert.equal((await ask({ socketPath, path, method: 'POST' })).status, 404, path);
    }
    assert.deepEqual(seen, []);
    assert.equal((await ask({ ...tcp, path: '/ingress/stalwart', method: 'POST' })).status, 200);
    assert.equal((await ask({ socketPath, path: '/login', headers: { 'x-forwarded-for': '203.0.113.9' } })).body, 'webmail');
    assert.deepEqual(seen.at(-1), ['/login', '127.0.0.1'], 'every Tor visitor shares one unspoofable rate-limit address');
  } finally { await close(listeners.all); }
  assert.throws(() => createListeners(() => {}, { tls: { options: {} }, webAccess: { mode: 'tor-only' } }), /without HTTPS/);
}));

test('a Tor installation publishes no web port and isolates Tor from mail services', () => folder(async (root) => {
  const output = join(root, 'state');
  const first = await renderLocalInstall({ output, domain: 'example.test', webAccess: { mode: 'tor-only' }, smtpTransport: { mode: 'direct', bindIPv4: '192.168.1.10' } });
  assert.match(first.origin, /^http:\/\/[a-z2-7]{56}\.onion$/);
  assert.equal(first.tls, undefined);
  const compose = JSON.parse(await readFile(join(output, 'compose.json'), 'utf8'));
  assert.deepEqual(compose.services.network.ports, ['127.0.0.1:18809:8080', '192.168.1.10:25:25']);
  assert.equal(compose.services.app.environment.HOST, undefined);
  const { tor } = compose.services;
  assert.deepEqual([tor.networks, tor.network_mode, tor.cap_drop, tor.read_only, tor.ports], [['onion'], undefined, ['ALL'], true, undefined]);
  assert.ok(tor.volumes.includes('web-socket:/run/pgmailcryp-web:ro'));
  assert.ok(!tor.volumes.some((volume) => volume.includes('/client') || volume.startsWith(`${output}:`)), 'Tor never receives the access key or other state');
  for (const name of ['network', 'bridge', 'stalwart']) assert.ok(!JSON.stringify(compose.services[name]).includes('web-socket'));
  assert.equal((await renderLocalInstall({ output, domain: 'example.test' })).origin, first.origin);
  await assert.rejects(renderLocalInstall({ output, domain: 'example.test', https: true }), /no web TLS/);
  await assert.rejects(renderLocalInstall({ output, domain: 'example.test', webAccess: { mode: 'vpn-only', cidrs: [] } }), /Leaving Tor/);
}));

test('moving an existing installation to Tor requires the installer to confirm it', () => folder(async (root) => {
  const output = join(root, 'state');
  const before = await renderLocalInstall({ output, domain: 'example.test', https: true, webAccess: { mode: 'vpn-only', cidrs: [] } });
  const saved = await readFile(join(output, 'installation.json'));
  await assert.rejects(renderLocalInstall({ output, domain: 'example.test', webAccess: { mode: 'tor-only' } }), /without users/);
  assert.deepEqual(await readFile(join(output, 'installation.json')), saved);
  const after = await renderLocalInstall({ output, domain: 'example.test', webAccess: { mode: 'tor-only' }, replaceOrigin: true });
  assert.equal(after.project, before.project);
  assert.match(after.origin, /\.onion$/);
}));
