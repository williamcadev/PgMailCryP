// SPDX-License-Identifier: Apache-2.0
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, chmod } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { get as httpsGet } from 'node:https';
import { get as httpGet } from 'node:http';
import { prepareTls } from './tls.mjs';
import { loadTls, validateCertificate } from '../../apps/server/src/tls.mjs';
import { createListeners } from '../../apps/server/src/listeners.mjs';
import { renderLocalInstall } from '../local/render.mjs';
import { execFileSync } from 'node:child_process';
let root, cert, key, tls;
before(async () => {
  root = await mkdtemp(join(tmpdir(), 'pgmailcryp-https-'));
  await prepareTls({ directory: root, mode: 'local', origin: 'https://localhost:18787' });
  cert = await readFile(join(root, 'tls', 'server.crt')); key = await readFile(join(root, 'tls', 'server.key'));
  tls = await loadTls(root, { origin: 'https://localhost:18787', tls: { mode: 'local' } });
});
after(async () => { await rm(root, { recursive: true, force: true }); });
function request(get, options) {
  return new Promise((accept, reject) => {
    const req = get(options, (res) => { let body = ''; res.on('data', (chunk) => { body += chunk; }); res.on('end', () => accept({ status: res.statusCode, headers: res.headers, body, protocol: res.socket?.getProtocol?.() })); });
    req.on('error', reject);
  });
}

test('certificate checks reject wrong host, mismatched key, expiration and readable private keys', async () => {
  assert.equal(tls.options.minVersion, 'TLSv1.2');
  assert.throws(() => validateCertificate(cert, key, 'https://wrong.example'), /hostname/);
  assert.throws(() => validateCertificate(cert, key, 'https://localhost', Date.now() + 40 * 86400000), /valid/);
  const other = join(root, 'other'); await prepareTls({ directory: other, mode: 'local', origin: 'https://localhost' });
  const otherKey = await readFile(join(other, 'tls', 'server.key'));
  assert.throws(() => validateCertificate(cert, otherKey, 'https://localhost'), /do not match/);
  await chmod(join(other, 'tls', 'server.key'), 0o644);
  await assert.rejects(loadTls(other, { origin: 'https://localhost', tls: { mode: 'local' } }), /private/);
});

test('real HTTPS verifies its certificate; private HTTP cannot serve login even with spoofed headers', async () => {
  let calls = 0;
  const listeners = createListeners((req, res) => { calls++; res.end(req.url); }, { tls, hsts: true });
  try {
    for (const server of listeners.all) await new Promise((accept) => server.listen(0, '127.0.0.1', accept));
    const httpPort = listeners.http.address().port, port = listeners.https.address().port;
    const options = { hostname: '127.0.0.1', servername: 'localhost', port, path: '/login', ca: cert, minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', agent: false };
    const secure = await request(httpsGet, options);
    assert.equal(secure.status, 200); assert.equal(secure.body, '/login'); assert.equal(secure.protocol, 'TLSv1.2');
    assert.equal(secure.headers['strict-transport-security'], 'max-age=31536000');
    await assert.rejects(request(httpsGet, { ...options, ca: undefined }), /self-signed/);
    const blocked = await request(httpGet, { hostname: '127.0.0.1', port: httpPort, path: '/api/auth/sign-in/email', headers: { 'x-forwarded-proto': 'https' }, agent: false });
    assert.equal(blocked.status, 426); assert.equal(calls, 1);
    const health = await request(httpGet, { hostname: '127.0.0.1', port: httpPort, path: '/healthz', agent: false });
    assert.equal(health.status, 200);
    const ingress = await request(httpGet, { hostname: '127.0.0.1', port: httpPort, method: 'POST', path: '/ingress/stalwart', agent: false });
    assert.equal(ingress.status, 200); assert.equal(calls, 2, 'SMTP ingress reaches its existing authentication handler');
    const recipient = await request(httpGet, { hostname: '127.0.0.1', port: httpPort, method: 'POST', path: '/ingress/stalwart/recipient', agent: false });
    assert.equal(recipient.status, 200); assert.equal(calls, 3, 'RCPT hook reaches its bearer authentication handler');
    for (const path of ['/ingress/stalwart/recipient?bypass=1', '/ingress/stalwart/recipient/']) {
      assert.equal((await request(httpGet, { hostname: '127.0.0.1', port: httpPort, method: 'POST', path, agent: false })).status, 426);
    }
    assert.equal((await request(httpGet, { hostname: '127.0.0.1', port: httpPort, path: '/ingress/stalwart/recipient', agent: false })).status, 426);
  } finally { await Promise.all(listeners.all.map((server) => new Promise((accept) => { server.close(accept); server.closeIdleConnections(); }))); }
});

test('HTTPS installer preserves its certificate and origin; only TLS is published, HTTP transitions are explicit', async () => {
  const output = join(root, 'installation');
  const first = await renderLocalInstall({ output, domain: 'example.test', https: true });
  assert.equal(first.origin, 'https://localhost:18787');
  const again = await renderLocalInstall({ output, domain: 'example.test' });
  assert.equal(first.tls.fingerprint, again.tls.fingerprint);
  const compose = JSON.parse(await readFile(join(output, 'compose.json'), 'utf8'));
  assert.equal(compose.services.network.ports[0], '127.0.0.1:18787:8443');
  assert.ok(!compose.services.network.ports.some((port) => port.endsWith(':8787')));
  await assert.rejects(renderLocalInstall({ output, domain: 'example.test', origin: 'https://wrong.example' }), /localhost/);
  const old = join(root, 'http'); await renderLocalInstall({ output: old, domain: 'example.test' });
  const original = await readFile(join(old, 'installation.json'));
  await assert.rejects(renderLocalInstall({ output: old, domain: 'example.test', https: true }), /separate installation/);
  assert.deepEqual(await readFile(join(old, 'installation.json')), original);
  const renewed = await renderLocalInstall({ output, domain: 'example.test', renewLocalTls: true });
  assert.notEqual(renewed.tls.fingerprint, first.tls.fingerprint);
  await assert.rejects(renderLocalInstall({ output: join(root, 'legacy'), domain: 'example.test', runtime: 'wrangler', https: true }), /native runtime/);
});

test('provided certificates require the installation hostname and retain their mode on rerun', async () => {
  const certFile = join(root, 'provided.crt'), keyFile = join(root, 'provided.key');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-sha256', '-days', '2', '-subj', '/CN=mail.example.test', '-addext', 'subjectAltName=DNS:mail.example.test', '-keyout', keyFile, '-out', certFile], { stdio: 'ignore' });
  const output = join(root, 'provided');
  const metadata = await renderLocalInstall({ output, domain: 'example.test', origin: 'https://mail.example.test', certFile, keyFile });
  assert.equal(metadata.tls.mode, 'provided');
  assert.equal((await renderLocalInstall({ output, domain: 'example.test' })).origin, 'https://mail.example.test');
  await assert.rejects(renderLocalInstall({ output: join(root, 'wrong'), domain: 'other.test', origin: 'https://mail.example.test', certFile, keyFile }), /belong/);
  await assert.rejects(renderLocalInstall({ output, domain: 'example.test', renewLocalTls: true }), /local HTTPS/);
});
