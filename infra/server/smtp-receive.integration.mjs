// SPDX-License-Identifier: Apache-2.0
// Explicit real installer + Stalwart test for both transports. Same private
// fixtures as stalwart-inbound.integration.mjs. No DNS change, no real peer and
// no Internet mail: direct mode publishes on a Docker-internal host address.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderLocalInstall } from '../local/render.mjs';
import { stalwartClient } from '../local/stalwart-config.mjs';
import { validateInternetProfile } from './internet-profile.mjs';
import { readBanner } from './smtp-probe.mjs';
import { renewReceiptCertificate } from './smtp-receive.mjs';
import { ensureOriginKey } from './smtp-transport.mjs';
import { saveSend } from './smtp-send.mjs';

const env = process.env;
for (const name of ['PROFILE', 'CERT', 'KEY', 'APP_IMAGE', 'TUNNEL_IMAGE']) if (!env[`PGMAILCRYP_SMTP_TEST_${name}`]) throw new Error(`Missing PGMAILCRYP_SMTP_TEST_${name}`);
const [appImage, tunnelImage] = [env.PGMAILCRYP_SMTP_TEST_APP_IMAGE, env.PGMAILCRYP_SMTP_TEST_TUNNEL_IMAGE];
for (const image of [appImage, tunnelImage]) if (!/^sha256:[a-f0-9]{64}$/.test(image)) throw new Error('Integration images must be immutable local SHA-256 IDs');
process.umask(0o077);
const certFile = env.PGMAILCRYP_SMTP_TEST_CERT, keyFile = env.PGMAILCRYP_SMTP_TEST_KEY;
const profile = validateInternetProfile({ ...JSON.parse(await readFile(env.PGMAILCRYP_SMTP_TEST_PROFILE, 'utf8')), publicIPv4: '203.0.113.10', publicIPv6: null, outbound: { mode: 'direct' } });
const tunnel = { version: 1, role: 'origin', publicIPv4: profile.publicIPv4, port: 51820, edgeAddress: '10.253.27.1', originAddress: '10.253.27.2', peerPublicKey: randomBytes(32).toString('base64') };

function run(command, args, { input, capture = false, allowFailure = false } = {}) {
  return new Promise((accept, reject) => {
    const child = spawn(command, args, { stdio: [input === undefined ? 'ignore' : 'pipe', capture ? 'pipe' : 'inherit', 'inherit'] });
    let output = ''; child.stdout?.on('data', (chunk) => { output += chunk; });
    child.once('error', reject);
    child.once('close', (code) => (code === 0 || allowFailure ? accept(output.trim()) : reject(new Error(`${command} failed (${code})`))));
    if (input !== undefined) { child.stdin.on('error', () => {}); child.stdin.end(input); }
  });
}

// Docker's default gateway is host-internal, even when docker0 has no carrier.
const bindIPv4 = await run('docker', ['network', 'inspect', 'bridge', '--format', '{{(index .IPAM.Config 0).Gateway}}'], { capture: true });
if (!/^172\.(1[6-9]|2\d|3[01])\.\d+\.\d+$/.test(bindIPv4)) throw new Error('The direct fixture requires an internal Docker gateway');

// Real DATA submission over verified STARTTLS. Passed on stdin, never in argv.
// Encrypted: PGP/MIME, accepted; anything else is refused at the end of DATA.
const pgpLines = (marker) => ['MIME-Version: 1.0', `Comments: ${marker}-body`, 'Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="b1"', '', '--b1', 'Content-Type: application/pgp-encrypted', '', 'Version: 1', '--b1', 'Content-Type: application/octet-stream', '', '-----BEGIN PGP MESSAGE-----', '', 'wcBMA0f', '-----END PGP MESSAGE-----', '--b1--'];
const deliver = (host, to, marker, encrypted = true) => `
import { connect } from 'node:net'; import { connect as secure } from 'node:tls'; import { createInterface } from 'node:readline';
const socket = connect(25, ${JSON.stringify(host)}); let active = socket, input, lines = [], waiting = [];
const timer = setTimeout(() => { console.error('SMTP delivery timed out'); process.exit(1); }, 60000);
const attach = (s) => { s.on('error', (e) => { console.error(e.message); process.exit(1); }); input = createInterface({ input: s }); input.on('line', (l) => { const n = waiting.shift(); n ? n(l) : lines.push(l); }); };
const line = () => lines.length ? Promise.resolve(lines.shift()) : new Promise((a) => waiting.push(a));
const expect = async (code, text) => { if (text) active.write(text + '\\r\\n'); for (;;) { const l = await line(); if (/^\\d{3}( |$)/.test(l)) { if (Number(l.slice(0, 3)) !== code) throw new Error('Expected ' + code + ', received ' + l.slice(0, 3)); return; } } };
attach(socket); await expect(220); await expect(250, 'EHLO sender.invalid'); await expect(220, 'STARTTLS'); input.close(); lines = [];
active = await new Promise((a, r) => { const s = secure({ socket, servername: ${JSON.stringify(profile.smtpHostname)}, rejectUnauthorized: true }, () => a(s)); s.once('error', r); }); attach(active);
await expect(250, 'EHLO sender.invalid'); await expect(250, 'MAIL FROM:<sender@external.invalid>'); await expect(250, ${JSON.stringify(`RCPT TO:<${to}>`)}); await expect(354, 'DATA');
await expect(${encrypted ? 250 : 550}, ['From: <sender@external.invalid>', ${JSON.stringify(`To: <${to}>`)}, ${JSON.stringify(`Subject: ${marker}-subject`)}, ${JSON.stringify(`Message-ID: <${marker}@external.invalid>`)}, ...${JSON.stringify(encrypted ? pgpLines(marker) : ['', `${marker}-body`])}, '.'].join('\\r\\n'));
clearTimeout(timer); active.write('QUIT\\r\\n'); active.destroy(); console.log(${JSON.stringify(encrypted ? 'accepted' : 'refused')});`;

async function exercise(mode, port) {
  const root = await mkdtemp(join(tmpdir(), `pgmailcryp-receive-${mode}-`)), state = join(root, 'state');
  const docker = (args, options) => run('docker', ['compose', '-f', join(state, 'compose.json'), ...args], options);
  const execNode = (source) => docker(['exec', '-T', 'app', 'node', '--input-type=module'], { input: source, capture: true });
  let installation;
  try {
    const transport = mode === 'direct' ? { smtpTransport: { mode, bindIPv4 } } : { smtpTunnel: tunnel };
    if (mode === 'vps') await ensureOriginKey(state);
    // Rendering the choice first avoids the real Internet probe, which correctly
    // refuses direct mode when the test host's provider filters port 25.
    installation = await renderLocalInstall({ domain: profile.domain, output: state, port, runtime: 'node', origin: profile.webOrigin, certFile, keyFile, webAccess: { mode: 'vpn-only', cidrs: [] }, ...transport });
    await run('docker', ['tag', appImage, `${installation.project}:local`]);
    if (mode === 'vps') await run('docker', ['tag', tunnelImage, `${installation.project}:smtp-tunnel`]);
    const profileFile = join(root, 'profile.json');
    await writeFile(profileFile, JSON.stringify(profile));
    const install = (...args) => run('node', [fileURLToPath(new URL('../local/install.mjs', import.meta.url)), '--domain', profile.domain, '--state', state, '--port', String(port), '--skip-build', ...args]);
    const host = mode === 'direct' ? bindIPv4 : tunnel.originAddress;
    let alice;
    const send = (marker, encrypted) => (mode === 'direct' ? run('node', ['--input-type=module'], { input: deliver(host, alice, marker, encrypted), capture: true }) : execNode(deliver(host, alice, marker, encrypted)));
    const listening = async () => JSON.parse(await execNode(`import { connect } from 'node:net';
const s = connect(25, ${JSON.stringify(mode === 'direct' ? '127.0.0.1' : host)}); s.once('connect', () => { console.log('true'); s.destroy(); }); s.once('error', () => console.log('false'));`));

    await install('--test-accounts');
    alice = JSON.parse(await readFile(join(state, 'test-accounts.json'), 'utf8')).find((account) => account.name === 'alice').email;
    assert.equal(await listening(), false, 'transport choice alone never opens receipt');
    await install('--smtp-receive', 'on', '--internet-profile', profileFile, '--smtp-cert', certFile, '--smtp-key', keyFile);
    assert.equal(await listening(), true);
    // Disposable device key: the private half exists only in this process.
    const privateKey = JSON.parse(await execNode(`
import { readFile } from 'node:fs/promises'; import { createRequire } from 'node:module'; import { DatabaseSync } from 'node:sqlite';
const require = createRequire('/app/apps/web/package.json'), pgp = await import(require.resolve('openpgp'));
const { domain } = JSON.parse(await readFile('/runtime/installation.json', 'utf8')), db = new DatabaseSync('/runtime/native/mail.sqlite');
if (db.prepare('SELECT count(*) n FROM user').get().n !== 2) throw new Error('Fixture users only');
const { publicKey, privateKey } = await pgp.generateKey({ type: 'curve25519', userIDs: [{ email: 'alice@' + domain }] });
db.prepare('INSERT INTO mailbox_pgp_key (mailbox_id,public_key_armored,fingerprint) VALUES (?,?,?)').run('pgmailcryp-test-alice', publicKey, (await pgp.readKey({ armoredKey: publicKey })).getFingerprint().toUpperCase());
db.close(); console.log(JSON.stringify(privateKey));`));
    const stored = (markers) => execNode(`
import { readFile, readdir } from 'node:fs/promises'; import { createRequire } from 'node:module'; import { DatabaseSync } from 'node:sqlite';
const require = createRequire('/app/apps/web/package.json'), pgp = await import(require.resolve('openpgp'));
const key = await pgp.readPrivateKey({ armoredKey: ${JSON.stringify(privateKey)} }), markers = ${JSON.stringify(markers)};
let found = [];
for (let i = 0; i < 60; i++) {
  const db = new DatabaseSync('/runtime/native/mail.sqlite', { readOnly: true });
  const rows = db.prepare('SELECT o.file FROM pgp_inbox_message m JOIN pgmailcryp_objects o ON o.key = m.r2_key').all(); db.close();
  found = await Promise.all(rows.map(async ({ file }) => (await pgp.decrypt({ message: await pgp.readMessage({ armoredMessage: await readFile('/runtime/native/objects/' + file, 'utf8') }), decryptionKeys: key })).data));
  if (markers.every((m) => found.some((text) => text.includes(m + '-subject') && text.includes(m + '-body')))) break;
  await new Promise((a) => setTimeout(a, 1000));
}
let leaks = 0;
for (const entry of await readdir('/runtime', { recursive: true, withFileTypes: true })) if (entry.isFile()) { const data = await readFile((entry.parentPath ?? entry.path) + '/' + entry.name); if (markers.some((m) => data.includes(m))) leaks++; }
console.log(JSON.stringify({ received: markers.filter((m) => found.some((text) => text.includes(m + '-subject') && text.includes(m + '-body'))).length, objects: found.length, leaks }));`).then(JSON.parse);

    // Sending: nothing reaches the Internet. The external domain is reserved
    // (.invalid), and the fixture tunnel has no real peer.
    const sending = async () => {
      const credentials = JSON.parse(await readFile(join(state, 'stalwart-admin.json'), 'utf8'));
      const client = stalwartClient(`http://127.0.0.1:${installation.adminPort}`, credentials.username, credentials.password);
      const queued = async () => (await client('QueuedMessage', 'query')).ids;
      const strategy = async () => { const { route, tls } = (await client('MtaOutboundStrategy', 'get', { ids: ['singleton'] })).list[0]; return `${route.else} ${tls.else}`; };
      const bridge = (to, kind) => execNode(`
import { readFile } from 'node:fs/promises'; import { randomUUID, createHash } from 'node:crypto'; import { createRequire } from 'node:module';
import { buildPgpWire } from '/app/packages/mail-core/src/pgp-wire.ts';
const require = createRequire('/app/apps/web/package.json'), pgp = await import(require.resolve('openpgp'));
const { PGP_SMTP_RELAY_TOKEN: token } = JSON.parse(await readFile('/runtime/secrets.json', 'utf8'));
const from = '${alice}', to = ${JSON.stringify(to)}, id = randomUUID();
const key = await pgp.readPrivateKey({ armoredKey: ${JSON.stringify(privateKey)} });
const ciphertext = await pgp.encrypt({ message: await pgp.createMessage({ text: 'outgoing' }), encryptionKeys: key.toPublic() });
const raw = ${JSON.stringify(kind)} === 'plain' ? Buffer.from('From: ' + from + '\\r\\nTo: ' + to + '\\r\\nSubject: plain\\r\\n\\r\\nreadable') : Buffer.from(buildPgpWire({ from, to: [to], cc: [], ciphertext, messageId: '<' + id + '@${profile.domain}>' }));
const response = await fetch('http://127.0.0.1:8788/send', { method: 'POST', headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' }, body: JSON.stringify({ deliveryId: id + ':' + createHash('sha256').update(to).digest('hex'), envelopeFrom: from, envelopeTo: to, rawBase64: raw.toString('base64') }) });
console.log(response.status);`).then(Number);
      const external = 'person@external.invalid';

      // Closed: the bridge refuses. Even a message placed straight into
      // Stalwart stays queued, without any contact with an MX server.
      assert.equal(await bridge(external), 403);
      assert.equal(await strategy(), "'pgmailcryp-closed' 'pgmailcryp-loopback'");
      await execNode(`
import { readFile } from 'node:fs/promises'; import { createRequire } from 'node:module';
const require = createRequire('/app/apps/server/package.json'), { createTransport } = require('nodemailer');
const { SMTP_RELAY_PASSWORD: pass } = JSON.parse(await readFile('/runtime/secrets.json', 'utf8'));
const t = createTransport({ host: '127.0.0.1', port: 1587, ignoreTLS: true, auth: { user: 'pgmailcryp-transport@${profile.domain}', pass } });
await t.sendMail({ envelope: { from: '${alice}', to: ['${external}'] }, from: '${alice}', to: '${external}', subject: 'held', text: 'held' }); t.close();`);
      await new Promise((accept) => setTimeout(accept, 6000));
      const held = await queued();
      assert.equal(held.length, 1, 'the closed route holds the message');
      const status = JSON.stringify((await client('QueuedMessage', 'get', { ids: held })).list);
      assert.match(status, /127\.0\.0\.1/, `held by the closed loopback route: ${status.slice(0, 600)}`);
      await client('QueuedMessage', 'set', { destroy: held });

      for (const [object, pattern] of [['DmarcReportSettings', /"aggregateSendFrequency":\{"match":\{\},"else":"disable"\}.*"failureSendFrequency":\{"match":\{\},"else":"false"/], ['TlsReportSettings', /"sendFrequency":\{"match":\{\},"else":"disable"/], ['DkimReportSettings', /"sendFrequency":\{"match":\{\},"else":"false"/], ['SpfReportSettings', /"sendFrequency":\{"match":\{\},"else":"false"/]]) {
        assert.match(JSON.stringify((await client(object, 'get', { ids: ['singleton'] })).list), pattern, `${object} disabled`);
      }

      // Prepared: DKIM exists, but the installer still refuses to open.
      await install('--smtp-send', 'prepare');
      assert.equal(await bridge(external), 403);
      assert.equal(await strategy(), "'pgmailcryp-closed' 'pgmailcryp-loopback'");
      assert.equal((await client('DkimSignature', 'get')).list.length, 1);
      const dns = JSON.parse(await readFile(join(state, 'smtp-send', 'dns.json'), 'utf8'));
      assert.deepEqual(dns.records.map((item) => item.type).sort(), ['A', 'MX', 'TXT', 'TXT', 'TXT']);
      const before = await readFile(join(state, 'installation.json'), 'utf8');
      await assert.rejects(install('--smtp-send', 'on'), /failed/);
      assert.equal(await readFile(join(state, 'installation.json'), 'utf8'), before, 'missing DNS changes nothing');
      assert.equal(await bridge(external), 403);

      // Open: simulate an installation whose public checks already passed.
      await saveSend(state, 'on');
      await install();
      assert.equal(await strategy(), "'pgmailcryp-internet' 'pgmailcryp-internet'");
      assert.equal(await bridge(external, 'plain'), 400, 'the open bridge still refuses readable mail');
      assert.equal(await bridge(external), 202, 'an OpenPGP message is accepted');
      // The reserved domain does not exist: its failure notice must come back
      // to the sender, encrypted at rest like every received message.
      const received = `
import { readFile } from 'node:fs/promises'; import { createRequire } from 'node:module'; import { DatabaseSync } from 'node:sqlite';
const require = createRequire('/app/apps/web/package.json'), pgp = await import(require.resolve('openpgp'));
const key = await pgp.readPrivateKey({ armoredKey: ${JSON.stringify(privateKey)} });
let result = { bounce: false, signed: false };
for (let i = 0; i < 60 && !(result.bounce && result.signed); i++) {
  const db = new DatabaseSync('/runtime/native/mail.sqlite', { readOnly: true });
  const rows = db.prepare('SELECT o.file FROM pgp_inbox_message m JOIN pgmailcryp_objects o ON o.key = m.r2_key').all(); db.close();
  for (const { file } of rows) {
    const { data } = await pgp.decrypt({ message: await pgp.readMessage({ armoredMessage: await readFile('/runtime/native/objects/' + file, 'utf8') }), decryptionKeys: key });
    if (/MAILER-DAEMON/i.test(data) && data.includes('person@external.invalid')) result.bounce = true;
    if (/^DKIM-Signature:/mi.test(data) && /d=${profile.domain.replaceAll('.', '\\.')}/.test(data) && data.includes('multipart/encrypted')) result.signed = true;
  }
  await new Promise((a) => setTimeout(a, 1000));
}
console.log(JSON.stringify(result));`;
      assert.equal(await bridge(alice), 202);
      assert.deepEqual(JSON.parse(await execNode(received)), { bounce: true, signed: true });
      await install('--smtp-send', 'off');
      assert.equal(await bridge(external), 403, 'off restores the recipient limit');
      assert.equal(await strategy(), "'pgmailcryp-closed' 'pgmailcryp-loopback'");
    };

    const first = `pgm${randomBytes(12).toString('hex')}`, second = `pgm${randomBytes(12).toString('hex')}`;
    assert.equal(await send(first), 'accepted');
    assert.deepEqual(await stored([first]), { received: 1, objects: 1, leaks: 0 });
    const plain = `pgm${randomBytes(12).toString('hex')}`;
    assert.equal(await send(plain, false), 'refused', 'plaintext refused inside the SMTP transaction');
    const owned = JSON.parse(await readFile(join(state, 'stalwart-inbound.json'), 'utf8')).certificateId;
    await install(); // A plain rerun must reopen receipt with the saved settings.
    assert.equal(await listening(), true);
    const renewed = await renewReceiptCertificate({ state, certFile, keyFile });
    assert.equal(renewed.status, 'receipt-open-internet-tests-required');
    assert.equal(JSON.parse(await readFile(join(state, 'stalwart-inbound.json'), 'utf8')).certificateId, owned, 'renewal does not duplicate the certificate');
    assert.equal(await send(second), 'accepted');
    assert.deepEqual(await stored([first, second]), { received: 2, objects: 2, leaks: 0 });
    await sending();
    await install('--smtp-send', 'off', '--smtp-receive', 'off');
    assert.equal(await listening(), false, 'off closes the listener');
    if (mode === 'direct') assert.equal((await readBanner({ host, port: 25, timeout: 3000 })).ok, false);
    const credentials = JSON.parse(await readFile(join(state, 'stalwart-admin.json'), 'utf8'));
    const listeners = (await stalwartClient(`http://127.0.0.1:${installation.adminPort}`, credentials.username, credentials.password)('NetworkListener', 'get')).list;
    assert.ok(!listeners.some((item) => item.name === 'pgmailcryp-internet'));
    console.log(`PASS ${mode}: installer activation, live safety check, real SMTP delivery, encrypted storage, decryption, rerun, renewal, guarded sending (closed, prepared, open), DKIM, failure notice and closing`);
  } finally {
    if (installation) {
      await docker(['down', '-v', '--remove-orphans'], { allowFailure: true });
      for (const tag of ['local', ...(mode === 'vps' ? ['smtp-tunnel'] : [])]) await run('docker', ['rmi', '--no-prune', `${installation.project}:${tag}`], { capture: true, allowFailure: true });
      // Only this new fixture's root-owned files, from an isolated container.
      await run('docker', ['run', '--rm', '--network', 'none', '--user', '0', '--mount', `type=bind,source=${root},target=/fixture`, appImage, 'node', '-e', "require('node:fs').rmSync('/fixture/state',{recursive:true,force:true})"]);
    }
    await rm(root, { recursive: true, force: true });
  }
}
const modes = (env.PGMAILCRYP_SMTP_TEST_MODES ?? 'vps,direct').split(',');
for (const [index, mode] of modes.entries()) {
  if (!['vps', 'direct'].includes(mode)) throw new Error('Test modes are vps and direct');
  await exercise(mode, Number(env.PGMAILCRYP_SMTP_TEST_PORT ?? 30787) + index * 100);
}
