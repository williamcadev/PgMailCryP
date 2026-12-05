// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, readlink, readdir, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { request } from 'node:https';
import { certificateCovers, mtaStsPolicy, publishTree, wkdPath, wkdServer } from './wkd.mjs';
import { smtpTunnelPlan } from './smtp-tunnel.mjs';

const HASH = 'iy9q119eutrkn8s1mk4r39qejnbu3n5q';

test('serves only the policy file and well-formed key hashes', () => {
  assert.equal(wkdPath(`/.well-known/openpgpkey/example.test/hu/${HASH}`, 'example.test'), `.well-known/openpgpkey/example.test/hu/${HASH}`);
  assert.equal(wkdPath(`/.well-known/openpgpkey/example.test/hu/${HASH}?l=Joe.Doe`, 'example.test'), `.well-known/openpgpkey/example.test/hu/${HASH}`);
  assert.equal(wkdPath('/.well-known/openpgpkey/example.test/policy', 'example.test'), '.well-known/openpgpkey/example.test/policy');
  for (const bad of ['/', '/api/auth/session', '/.well-known/openpgpkey/example.test/hu/../../../secrets.json', '/.well-known/openpgpkey/other.test/policy', `/.well-known/openpgpkey/example.test/hu/${HASH}x`]) assert.equal(wkdPath(bad, 'example.test'), null, bad);
});

test('replaces the published tree atomically and removes the old one', async () => {
  const root = await mkdtemp(join(tmpdir(), 'wkd-'));
  await publishTree(root, new Map([['.well-known/openpgpkey/example.test/policy', new Uint8Array()]]));
  const first = await readlink(join(root, 'current'));
  await publishTree(root, new Map([[`.well-known/openpgpkey/example.test/hu/${HASH}`, new Uint8Array([1, 2])]]));
  assert.notEqual(await readlink(join(root, 'current')), first);
  assert.deepEqual((await readdir(root)).filter((name) => name.startsWith('tree-')).length, 1);
  assert.deepEqual([...await readFile(join(root, 'current', `.well-known/openpgpkey/example.test/hu/${HASH}`))], [1, 2]);
  await assert.rejects(publishTree(root, new Map([['../escape', new Uint8Array()]])));
});

test('publishes world-readable files even under a private umask', async () => {
  const root = join(await mkdtemp(join(tmpdir(), 'wkd-umask-')), 'wkd');
  const previous = process.umask(0o077);
  try { await publishTree(root, new Map([[`.well-known/openpgpkey/example.test/hu/${HASH}`, new Uint8Array([1])]])); }
  finally { process.umask(previous); }
  const mode = async (path) => (await stat(join(root, path))).mode & 0o777;
  assert.equal(await mode('.'), 0o755);
  assert.equal(await mode('current'), 0o755);
  assert.equal(await mode('current/.well-known/openpgpkey/example.test/hu'), 0o755);
  assert.equal(await mode(`current/.well-known/openpgpkey/example.test/hu/${HASH}`), 0o644);
});

test('answers over TLS with the key and nothing else', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'wkd-tls-'));
  try { execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2', '-subj', '/CN=openpgpkey.example.test', '-addext', 'subjectAltName=DNS:openpgpkey.example.test', '-keyout', join(dir, 'key.pem'), '-out', join(dir, 'cert.pem')], { stdio: 'ignore' }); }
  catch { t.skip('openssl unavailable'); return; }
  const cert = await readFile(join(dir, 'cert.pem')), key = await readFile(join(dir, 'key.pem'));
  assert.equal(certificateCovers(cert, 'openpgpkey.example.test'), true);
  assert.equal(certificateCovers(cert, 'openpgpkey.other.test'), false);
  await publishTree(dir, new Map([[`.well-known/openpgpkey/example.test/hu/${HASH}`, new Uint8Array([7])]]));
  const mtaSts = mtaStsPolicy({ mode: 'enforce', mx: 'smtp.example.test', maxAge: 86400 });
  const server = wkdServer({ root: dir, domain: 'example.test', cert, key, mtaSts });
  await new Promise((accept) => server.listen(0, '127.0.0.1', accept));
  const get = (path, method = 'GET', host = 'openpgpkey.example.test') => new Promise((accept, reject) => request({ host: '127.0.0.1', port: server.address().port, path, method, headers: { host }, rejectUnauthorized: false }, (res) => { const chunks = []; res.on('data', (c) => chunks.push(c)); res.on('end', () => accept({ status: res.statusCode, body: Buffer.concat(chunks), cors: res.headers['access-control-allow-origin'], type: res.headers['content-type'] })); }).on('error', reject).end());
  try {
    const found = await get(`/.well-known/openpgpkey/example.test/hu/${HASH}`);
    assert.equal(found.status, 200); assert.deepEqual([...found.body], [7]); assert.equal(found.cors, '*');
    assert.equal((await get('/.well-known/openpgpkey/example.test/hu/ybndrfg8ejkmcpqxot1uwisza345h769')).status, 404);
    assert.equal((await get('/')).status, 404);
    assert.equal((await get(`/.well-known/openpgpkey/example.test/hu/${HASH}`, 'POST')).status, 405);
    assert.equal((await get('/.well-known/mta-sts.txt')).status, 404, 'the policy exists only under mta-sts.<domain>');
    const policy = await get('/.well-known/mta-sts.txt', 'GET', 'mta-sts.example.test:443');
    assert.equal(policy.status, 200); assert.match(policy.type, /^text\/plain/);
    assert.equal(policy.body.toString(), 'version: STSv1\r\nmode: enforce\r\nmx: smtp.example.test\r\nmax_age: 86400\r\n');
    assert.equal((await get(`/.well-known/openpgpkey/example.test/hu/${HASH}`, 'GET', 'mta-sts.example.test')).status, 404, 'no keys under the policy host');
    assert.equal((await get('/.well-known/mta-sts.txt', 'POST', 'mta-sts.example.test')).status, 405);
  } finally { server.close(); }
});

test('the VPS tunnel forwards 443 only to the key directory port, only when enabled', () => {
  const base = { version: 1, edgeAddress: '10.253.25.1', originAddress: '10.253.25.2', publicIPv4: '203.0.113.5', port: 51820, peerPublicKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=' };
  const off = smtpTunnelPlan({ ...base, role: 'edge', publicInterface: 'eth0' }).nft;
  assert.ok(!off.includes('443') && !off.includes('4443'));
  const on = smtpTunnelPlan({ ...base, role: 'edge', publicInterface: 'eth0', wkd: true }).nft;
  assert.match(on, /tcp dport 443 dnat to 10\.253\.25\.2:4443/);
  assert.ok(!/8787|8443|8080/.test(on));
  assert.match(smtpTunnelPlan({ ...base, role: 'origin', wkd: true }).nft, /iifname "pgsmtp0" tcp dport 4443 accept/);
  assert.throws(() => smtpTunnelPlan({ ...base, role: 'origin', wkd: 'yes' }));
});

test('MTA-STS policy is validated', () => {
  assert.throws(() => mtaStsPolicy({ mode: 'strict', mx: 'smtp.example.test', maxAge: 86400 }));
  assert.throws(() => mtaStsPolicy({ mode: 'enforce', mx: 'smtp.example.test\r\nmx: evil.test', maxAge: 86400 }));
  assert.throws(() => mtaStsPolicy({ mode: 'enforce', mx: 'smtp.example.test', maxAge: 60 }));
  assert.match(mtaStsPolicy({ mode: 'none', mx: 'smtp.example.test', maxAge: 86400 }), /^version: STSv1\r\nmode: none\r\n/);
});
