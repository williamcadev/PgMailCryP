// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import nodemailer from 'nodemailer';
import { createSmtpEmailSender, createStalwartTransport } from '../src/email-sender.mjs';

const stream = () => nodemailer.createTransport({ streamTransport: true, buffer: true, newline: 'unix' });

test('builder messages become MIME with envelope-only BCC, threading headers and byte attachments', async () => {
  const transport = stream(), sent = [];
  const original = transport.sendMail.bind(transport);
  transport.sendMail = async (mail) => { const info = await original(mail); sent.push(info); return info; };
  const sender = createSmtpEmailSender({ transport, domain: 'Example.test' });
  const result = await sender.send({
    from: { name: 'Équipe', email: 'noreply@example.test' }, to: 'owner@external.test', bcc: ['hidden@external.test'],
    subject: 'Invitation', text: 'Bonjour', html: '<p>Bonjour</p>', headers: { 'In-Reply-To': '<a@example.test>' },
    attachments: [{ disposition: 'attachment', filename: 'a.bin', type: 'application/octet-stream', content: new Uint8Array([0, 255, 7]) }],
  });
  assert.match(result.messageId, /^<.+@.+>$/);
  const raw = sent[0].message.toString();
  assert.deepEqual(sent[0].envelope, { from: 'noreply@example.test', to: ['owner@external.test', 'hidden@external.test'] });
  // The stream transport keeps Bcc for inspection; SMTP submission strips it.
  assert.match(raw, /^To: owner@external\.test$/m); assert.match(raw, /^In-Reply-To: <a@example\.test>$/m);
  assert.match(raw, /filename=a\.bin/); assert.match(raw, /AP8H/);
});

test('foreign senders, missing recipients and file or URL attachments are refused before SMTP', async () => {
  let calls = 0;
  const sender = createSmtpEmailSender({ transport: { sendMail: async () => { calls++; return {}; } }, domain: 'example.test' });
  await assert.rejects(sender.send({ from: 'x@other.test', to: 'a@external.test', subject: 's', text: 't' }), /domain not allowed/);
  await assert.rejects(sender.send({ from: 'x@example.test', to: [], subject: 's', text: 't' }), /recipient/);
  await assert.rejects(sender.send({ from: 'x@example.test', to: 'a@external.test\r\nBcc: b@evil.test', subject: 's', text: 't' }), /Invalid recipient/);
  await assert.rejects(sender.send({ from: 'x@example.test', to: 'a@external.test', subject: 's', text: 't', attachments: [{ filename: 'p', path: '/etc/passwd' }] }), /attachment/);
  assert.equal(calls, 0);
});

test('SMTP failures keep the retry class without echoing server text', async () => {
  const failing = (error) => createSmtpEmailSender({ transport: { sendMail: async () => { throw error; } }, domain: 'example.test' });
  const mail = { from: 'x@example.test', to: 'a@external.test', subject: 's', text: 't' };
  await assert.rejects(failing(Object.assign(new Error('550 secret detail'), { responseCode: 550 })).send(mail), (e) => /^SMTP 550/.test(e.message) && !e.message.includes('secret'));
  await assert.rejects(failing(Object.assign(new Error('451 secret'), { responseCode: 451 })).send(mail), (e) => /SMTP 451/.test(e.message) && !/rejected/.test(e.message));
  await assert.rejects(failing(new Error('ECONNREFUSED')).send(mail), /unavailable/);
});

test('plaintext submission is restricted to loopback with a real secret', () => {
  assert.throws(() => createStalwartTransport({ host: '192.0.2.1', user: 'u@example.test', password: 'p'.repeat(40) }), /loopback/);
  assert.throws(() => createStalwartTransport({ user: 'u@example.test', password: 'short' }), /credentials/);
  createStalwartTransport({ user: 'u@example.test', password: 'p'.repeat(40) }).close();
});
