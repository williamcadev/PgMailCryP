// SPDX-License-Identifier: Apache-2.0
// Offline verification of a staged RSA-SHA256 signature on disposable test mail.
// The stored envelope is fetched as ciphertext; OpenPGP keys stay on this device.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createHash, createPublicKey, verify } from 'node:crypto';
import * as openpgp from 'openpgp';
const { PGP_TEST_ARMORED_INBOX: inboxFile, PGP_TEST_DKIM_PUBLIC: publicFile, PGP_TEST_ACCOUNTS: accountFile } = process.env;
if (!inboxFile || !publicFile || !accountFile) throw new Error('Set private test ciphertext, public DKIM metadata and seeded test-account paths');
const accounts = JSON.parse(await readFile(accountFile, 'utf8'));
const account = accounts.find((entry) => entry.name === 'bob');
if (!account?.mailboxId?.startsWith('pgmailcryp-test-')) throw new Error('Disposable seeded account required');
const devices = JSON.parse(await readFile(accountFile + '.browser.json', 'utf8'));
const device = Object.values(devices[account.email]).map((value) => JSON.parse(value)).find((value) => value.privateKeyArmored);
const key = await openpgp.decryptKey({ privateKey: await openpgp.readPrivateKey({ armoredKey: device.privateKeyArmored }), passphrase: 'PGP browser phrase secrète 123!' });
const plain = await openpgp.decrypt({ message: await openpgp.readMessage({ armoredMessage: await readFile(inboxFile, 'utf8') }), decryptionKeys: key, format: 'binary' });
const raw = Buffer.from(plain.data).toString('latin1'), split = raw.indexOf('\r\n\r\n');
assert.ok(split > 0, 'stored envelope contains wire MIME');
const headers = [];
for (const line of raw.slice(0, split).split('\r\n')) {
  if (/^[ \t]/.test(line)) headers[headers.length - 1] += '\r\n' + line;
  else headers.push(line);
}
const signature = headers.find((header) => /^DKIM-Signature:/i.test(header));
assert.ok(signature, 'Stalwart appended a DKIM signature');
const tags = Object.fromEntries(signature.slice(signature.indexOf(':') + 1).replace(/\r\n[ \t]+/g, ' ').split(';').filter((part) => part.includes('=')).map((part) => { const index = part.indexOf('='); return [part.slice(0, index).trim(), part.slice(index + 1).trim()]; }));
const staged = JSON.parse(await readFile(publicFile, 'utf8'));
assert.equal(tags.a, 'rsa-sha256'); assert.equal(tags.d, staged.domain); assert.equal(tags.s, staged.selector);
assert.equal(tags.l, undefined, 'signature covers the entire body');
const [headerMode, bodyMode] = (tags.c ?? 'simple/simple').split('/');
assert.ok(['simple', 'relaxed'].includes(headerMode) && ['simple', 'relaxed'].includes(bodyMode));
let body = raw.slice(split + 4);
if (bodyMode === 'relaxed') body = body.split('\r\n').map((line) => line.replace(/[ \t]+$/g, '').replace(/[ \t]+/g, ' ')).join('\r\n');
body = body.replace(/(?:\r\n)*$/, '') + '\r\n';
assert.equal(createHash('sha256').update(Buffer.from(body, 'latin1')).digest('base64'), tags.bh.replace(/\s/g, ''), 'complete SMTP body hash matches');
function canonical(header) {
  if (headerMode === 'simple') return header;
  const index = header.indexOf(':');
  return header.slice(0, index).toLowerCase().trim() + ':' + header.slice(index + 1).replace(/\r\n/g, '').replace(/[ \t]+/g, ' ').trim();
}
const used = new Set(), signed = [];
for (const name of tags.h.toLowerCase().split(':').map((part) => part.trim())) {
  for (let index = headers.length - 1; index >= 0; index--) {
    if (!used.has(index) && headers[index].slice(0, headers[index].indexOf(':')).toLowerCase() === name) { used.add(index); signed.push(canonical(headers[index]) + '\r\n'); break; }
  }
}
signed.push(canonical(signature.replace(/\bb[ \t]*=[^;]*/, 'b=')));
const publicKey = createPublicKey({ key: Buffer.from(staged.publicKey, 'base64'), type: 'spki', format: 'der' });
assert.equal(verify('RSA-SHA256', Buffer.from(signed.join(''), 'latin1'), publicKey, Buffer.from(tags.b.replace(/\s/g, ''), 'base64')), true, 'RSA signature matches the staged public DNS key');
console.log('PASS: actual Stalwart DKIM selector/domain, complete SMTP body hash and RSA signature verified after on-device OpenPGP decryption.');
