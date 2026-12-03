// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { access, mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { TLSSocket, createSecureContext } from 'node:tls';
import { X509Certificate } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { prepareTls } from './tls.mjs';
import { applyReceipt, disableReceipt, planReceipt, readReceipt, renewReceiptCertificate, saveReceipt } from './smtp-receive.mjs';

const run = promisify(execFile);
const profile = { version: 1, domain: 'example.test', webOrigin: 'https://mail.example.test', smtpHostname: 'smtp.example.test', dkimSelector: 'test-1', publicIPv4: '203.0.113.2', outbound: { mode: 'direct' } };
const direct = { mode: 'direct', bindIPv4: '192.168.1.20' };
const tunnel = { version: 1, role: 'origin', publicIPv4: profile.publicIPv4, port: 51820, edgeAddress: '10.253.25.1', originAddress: '10.253.25.2', peerPublicKey: Buffer.alloc(32, 1).toString('base64') };
const verify = async (cert) => ({ fingerprint: `FP:${cert}`, expires: 'later' });

async function fixture(work) {
  const root = await mkdtemp(join(tmpdir(), 'pgmailcryp-receive-'));
  const files = { certFile: join(root, 'cert'), keyFile: join(root, 'key') };
  await writeFile(files.certFile, 'one'); await writeFile(files.keyFile, 'secret-one', { mode: 0o600 });
  const state = join(root, 'state'); await mkdir(state);
  await writeFile(join(state, 'secrets.json'), JSON.stringify({ STALWART_INGRESS_TOKEN: 'x'.repeat(44) }));
  try { await work({ root, state, files }); } finally { await rm(root, { recursive: true, force: true }); }
}
const plan = (files, change = {}) => planReceipt({ domain: 'example.test', smtpTransport: direct, profile, ...files, verify, ...change });

test('receipt is refused for another domain, a closed transport, a mismatched VPS or an untrusted certificate', () => fixture(async ({ files }) => {
  assert.equal((await plan(files)).network.mode, 'direct');
  assert.deepEqual((await plan(files, { smtpTransport: { mode: 'vps' }, smtpTunnel: tunnel })).network, tunnel);
  await assert.rejects(plan(files, { domain: 'other.test' }), /another domain/);
  await assert.rejects(plan(files, { smtpTransport: { mode: 'local' } }), /requires direct or vps/);
  await assert.rejects(plan(files, { smtpTransport: { mode: 'vps' }, smtpTunnel: { ...tunnel, publicIPv4: '203.0.113.9' } }), /matching/);
  await assert.rejects(plan({}), /--smtp-cert/);
  await prepareTls({ directory: join(files.certFile, '..'), mode: 'local', origin: 'https://localhost' });
  const tls = join(files.certFile, '../tls');
  await assert.rejects(plan({ certFile: join(tls, 'server.crt'), keyFile: join(tls, 'server.key') }, { verify: undefined }), /cover|trusted/);
}));

test('certificate pairs are private, replaced together, and disabling keeps no active configuration', () => fixture(async ({ state, files }) => {
  assert.equal(await readReceipt(state), undefined);
  const first = await saveReceipt(state, await plan(files));
  assert.equal((await stat(first.keyFile)).mode & 0o777, 0o600);
  await writeFile(files.certFile, 'two'); await writeFile(files.keyFile, 'secret-two');
  const second = await saveReceipt(state, await plan(files));
  assert.deepEqual([await readFile(second.certFile, 'utf8'), await readFile(second.keyFile, 'utf8')], ['two', 'secret-two']);
  await assert.rejects(access(first.keyFile), { code: 'ENOENT' });
  assert.equal((await readdir(join(state, 'smtp-receive'))).length, 2);
  await disableReceipt(state); await disableReceipt(state);
  assert.equal(await readReceipt(state), undefined);
}));

async function apply({ state, files }, { hook = true, check = true, close = true } = {}) {
  const value = await plan(files); await saveReceipt(state, value);
  const calls = [];
  const client = async (object, operation) => {
    if (operation === 'set') { calls.push('close'); if (!close) throw new Error('api down'); }
    return { list: object === 'NetworkListener' ? [{ id: 'public', name: 'pgmailcryp-internet' }, { id: 'local', name: 'pgmailcryp-smtp' }] : [] };
  };
  const runtime = {
    url: 'http://127.0.0.1:1', restart: async () => { calls.push('restart'); },
    execNode: async (source, args = []) => {
      if (!args.length) { if (!hook) throw new Error('app stopped'); return '{"status":200}'; }
      calls.push(args); if (!check) throw new Error('SMTP accepts a sender without TLS'); return '{}';
    },
  };
  const configure = async (options) => { assert.equal((await options.probeHook()).status, 200); calls.push('configure'); };
  return { calls, result: applyReceipt({ state, plan: value, runtime, configure, client, attempts: 2, pause: 1 }) };
}
test('receipt opens only after the live check, and closes again if that check fails', () => fixture(async (context) => {
  const good = await apply(context);
  assert.equal((await good.result).status, 'receipt-open-internet-tests-required');
  assert.deepEqual(good.calls, ['configure', 'restart', ['check-receipt', '127.0.0.1', '25', 'smtp.example.test', 'FP:one']]);
  const bad = await apply(context, { check: false });
  await assert.rejects(bad.result, /closed again: SMTP accepts/);
  assert.deepEqual(bad.calls.filter((item) => typeof item === 'string'), ['configure', 'restart', 'close', 'restart']);
  await assert.rejects((await apply(context, { check: false, close: false })).result, /Stop it now/);
  const outage = await apply(context, { hook: false });
  await assert.rejects(outage.result, /left unchanged/);
  assert.deepEqual(outage.calls, [], 'an application outage never closes an existing listener');
}));

test('renewal shares the maintenance lock, always releases it, and rejects an inactive receipt', () => fixture(async ({ state, files }) => {
  await writeFile(join(state, 'installation.json'), JSON.stringify({ domain: 'example.test', adminPort: 1, smtpTransport: direct }));
  const renew = (options = {}) => renewReceiptCertificate({ state, ...files, verify, apply: async ({ plan: value }) => value.fingerprint, ...options });
  await assert.rejects(renew(), /not enabled/);
  await saveReceipt(state, await plan(files));
  await writeFile(files.certFile, 'renewed');
  const lock = join(state, '.maintenance-lock');
  await mkdir(lock);
  await assert.rejects(renew(), /maintenance is in progress/);
  await access(lock);
  assert.equal(await readFile((await readReceipt(state)).certFile, 'utf8'), 'one');
  await rm(lock, { recursive: true });
  assert.equal(await renew(), 'FP:renewed');
  await assert.rejects(renew({ apply: async () => { throw new Error('failed'); } }), /failed/);
  await assert.rejects(access(lock), { code: 'ENOENT' });
}));

test('live check validates real STARTTLS and catches each unsafe server', async () => {
  const root = await mkdtemp(join(tmpdir(), 'pgmailcryp-live-'));
  const script = fileURLToPath(new URL('./smtp-receive-check.mjs', import.meta.url));
  let server;
  try {
    await prepareTls({ directory: root, mode: 'local', origin: 'https://localhost' });
    const cert = await readFile(join(root, 'tls/server.crt')), key = await readFile(join(root, 'tls/server.key'));
    const fingerprint = new X509Certificate(cert).fingerprint256;
    let mode;
    server = createServer((socket) => {
      const serve = (stream, secure) => {
        stream.on('error', () => {});
        const data = (chunk) => {
          const line = chunk.toString();
          if (line.startsWith('EHLO')) stream.write(`250-test\r\n${mode === 'auth' ? '250-AUTH PLAIN\r\n' : ''}250 STARTTLS\r\n`);
          else if (line.startsWith('STARTTLS')) {
            if (mode === 'no-tls') return stream.write('502 no\r\n');
            stream.removeListener('data', data); stream.write('220 go\r\n');
            serve(new TLSSocket(socket, { isServer: true, secureContext: createSecureContext({ cert, key }) }), true);
          } else if (line.startsWith('MAIL')) stream.write(secure || mode === 'plain' ? '250 ok\r\n' : '503 tls first\r\n');
          else if (line.startsWith('RCPT')) stream.write(mode === 'relay' ? '250 ok\r\n' : mode === 'defer' ? '451 later\r\n' : '550 no\r\n');
          else assert.fail(`Unexpected command ${line}`);
        };
        stream.on('data', data);
      };
      serve(socket, false); socket.write('220 test\r\n');
    });
    await new Promise((accept) => server.listen(0, '127.0.0.1', accept));
    const check = (name, expected = fingerprint) => { mode = name; return run(process.execPath, [script, 'check-receipt', '127.0.0.1', String(server.address().port), 'localhost', expected], { env: { ...process.env, NODE_EXTRA_CA_CERTS: join(root, 'tls/server.crt') } }); };
    assert.match((await check('safe')).stdout, /verified/);
    for (const [name, message] of [['plain', /without TLS/], ['no-tls', /STARTTLS/], ['auth', /advertises authentication/], ['relay', /relaying/], ['defer', /relaying/]]) await assert.rejects(check(name), (error) => message.test(error.stderr), name);
    await assert.rejects(check('safe', 'OTHER'), (error) => /installed certificate/.test(error.stderr));
    mode = 'safe';
    await assert.rejects(run(process.execPath, [script, 'check-receipt', '127.0.0.1', String(server.address().port), 'localhost', fingerprint]), (error) => /self-signed|verify/.test(error.stderr), 'untrusted certificates fail');
  } finally { server?.close(); await rm(root, { recursive: true, force: true }); }
});

test('installer validates receipt options before creating any state', async () => {
  const root = await mkdtemp(join(tmpdir(), 'pgmailcryp-receive-args-')), state = join(root, 'state');
  const installer = fileURLToPath(new URL('../local/install.mjs', import.meta.url));
  try {
    for (const [args, message] of [
      [['--smtp-receive', 'maybe'], /on or off/], [['--smtp-receive', 'on'], /requires --internet-profile/],
      [['--internet-profile', 'x'], /require --smtp-receive on/], [['--smtp-receive', 'on', '--internet-profile', 'x', '--smtp-cert', 'x'], /both/],
    ]) {
      await assert.rejects(run(process.execPath, [installer, '--domain', 'example.test', '--state', state, ...args]), (error) => message.test(error.stderr), args.join(' '));
      await assert.rejects(access(state), { code: 'ENOENT' });
    }
  } finally { await rm(root, { recursive: true, force: true }); }
});
