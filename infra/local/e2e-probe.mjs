// SPDX-License-Identifier: Apache-2.0
// End-to-end probe for a DISPOSABLE test installation, run inside the app
// container (stdin or file). Alice's real OpenPGP key encrypts and signs a
// PGP/MIME message to Bob; it goes through the bundled Stalwart submission,
// Stalwart's queue, the bridge and the encrypted store. `check` then decrypts
// Bob's stored copy with Bob's private key, as his device would.
//
//   node infra/local/e2e-probe.mjs send   → prints {"marker": "..."}
//   node infra/local/e2e-probe.mjs check MARKER → exit 0 once decrypted, 3 if not arrived
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { connect } from 'node:net';
import { createInterface } from 'node:readline';
import { join } from 'node:path';

const state = process.env.PGMAILCRYP_STATE ?? '/runtime';
const workspace = process.env.PGMAILCRYP_WORKSPACE ?? '/app';
const openpgp = await import(createRequire(join(workspace, 'apps/web/package.json')).resolve('openpgp'));
const installation = JSON.parse(await readFile(join(state, 'installation.json'), 'utf8'));
if (installation.mode !== 'isolated-local-test') throw new Error('The end-to-end probe runs only on a disposable test installation');
const accounts = JSON.parse(await readFile(join(state, 'test-accounts.json'), 'utf8'));
const alice = accounts.find((item) => item.name === 'alice'), bob = accounts.find((item) => item.name === 'bob');
const open = async (account) => openpgp.decryptKey({ privateKey: await openpgp.readPrivateKey({ armoredKey: account.privateKeyArmored }), passphrase: account.passphrase });

async function submit(from, to, data) {
  const password = (await readFile(join(state, 'smtp-password'), 'utf8')).trim();
  const user = `pgmailcryp-transport@${installation.domain}`;
  const socket = connect({ host: '127.0.0.1', port: Number(process.env.PGMAILCRYP_SUBMISSION_PORT ?? 1587) });
  const lines = [], waiting = [];
  createInterface({ input: socket }).on('line', (line) => { const next = waiting.shift(); if (next) next(line); else lines.push(line); });
  const line = () => lines.length ? Promise.resolve(lines.shift()) : new Promise((accept) => waiting.push(accept));
  const reply = async () => { for (;;) { const value = await line(); if (/^\d{3} /.test(value)) return Number(value.slice(0, 3)); } };
  const say = async (text, expect) => { socket.write(`${text}\r\n`); const code = await reply(); if (code !== expect) throw new Error(`SMTP ${text.split(' ')[0]} answered ${code}`); };
  const timer = setTimeout(() => socket.destroy(new Error('SMTP submission timed out')), 30_000);
  try {
    if (await reply() !== 220) throw new Error('No submission banner');
    await say('EHLO e2e.invalid', 250);
    await say(`AUTH PLAIN ${Buffer.from(`\0${user}\0${password}`).toString('base64')}`, 235);
    await say(`MAIL FROM:<${from}>`, 250);
    await say(`RCPT TO:<${to}>`, 250);
    await say('DATA', 354);
    await say(`${data.replace(/\r?\n/g, '\r\n').replace(/^\./gm, '..')}\r\n.`, 250);
    socket.write('QUIT\r\n');
  } finally { clearTimeout(timer); socket.end(); }
}

async function send() {
  const marker = randomBytes(12).toString('hex');
  const inner = `Content-Type: text/plain; charset=utf-8\r\n\r\nPgMailCryP end-to-end ${marker}\r\n`;
  const armored = await openpgp.encrypt({
    message: await openpgp.createMessage({ text: inner }),
    encryptionKeys: await openpgp.readKey({ armoredKey: (await open(bob)).toPublic().armor() }),
    signingKeys: await open(alice),
  });
  const boundary = `e2e-${randomBytes(8).toString('hex')}`;
  const message = [
    `From: <${alice.email}>`, `To: <${bob.email}>`, 'Subject: ...', `Message-ID: <${marker}@${installation.domain}>`, `Date: ${new Date().toUTCString()}`,
    'MIME-Version: 1.0', `Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="${boundary}"`, '',
    `--${boundary}`, 'Content-Type: application/pgp-encrypted', '', 'Version: 1', '',
    `--${boundary}`, 'Content-Type: application/octet-stream; name="encrypted.asc"', '', armored.trim(), '', `--${boundary}--`, '',
  ].join('\n');
  await submit(alice.email, bob.email, message);
  console.log(JSON.stringify({ marker }));
}

async function check(marker) {
  const db = new DatabaseSync(join(state, 'native', 'mail.sqlite'), { readOnly: true });
  let rows;
  try {
    rows = db.prepare('SELECT o.file FROM pgp_inbox_message m JOIN pgmailcryp_objects o ON o.key = m.r2_key WHERE m.mailbox_id = ? ORDER BY m.received_at DESC LIMIT 20').all(bob.mailboxId);
  } finally { db.close(); }
  const key = await open(bob);
  const aliceKey = await openpgp.readKey({ armoredKey: (await open(alice)).toPublic().armor() });
  for (const row of rows) {
    // Storage layer: the server encrypted the received MIME to Bob's key.
    const stored = await readFile(join(state, 'native', 'objects', row.file), 'utf8');
    const { data: mime } = await openpgp.decrypt({ message: await openpgp.readMessage({ armoredMessage: stored }), decryptionKeys: key });
    const armored = /-----BEGIN PGP MESSAGE-----[\s\S]+?-----END PGP MESSAGE-----/.exec(mime)?.[0];
    if (!armored) continue;
    // Sender layer: what Alice encrypted on her device, signed with her key.
    const inner = await openpgp.decrypt({ message: await openpgp.readMessage({ armoredMessage: armored }), decryptionKeys: key, verificationKeys: aliceKey, expectSigned: true });
    if (inner.data.includes(marker)) { console.log(JSON.stringify({ status: 'decrypted', signature: 'verified' })); return; }
  }
  console.log(JSON.stringify({ status: 'not-arrived', stored: rows.length }));
  process.exitCode = 3;
}

const [command, marker] = process.argv.slice(2);
try {
  if (command === 'send') await send();
  else if (command === 'check' && /^[a-f0-9]{24}$/.test(marker ?? '')) await check(marker);
  else throw new Error('Usage: e2e-probe.mjs send | check MARKER');
} catch (error) { console.error(error.message); process.exitCode = 1; }
