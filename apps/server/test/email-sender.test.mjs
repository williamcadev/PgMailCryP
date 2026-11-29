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

test('isolated installations refuse external To, Cc and Bcc before SMTP submission', async () => {
  const sent = [];
  const sender = createSmtpEmailSender({ transport: { sendMail: async (mail) => { sent.push(mail); return { messageId: '<test@example.test>' }; } }, domain: 'example.test', allowedRecipientDomains: ['Example.Test'] });
  const mail = { from: 'noreply@example.test', to: 'alice@example.test', subject: 's', text: 't' };
  for (const recipients of [{ to: 'a@external.test' }, { cc: 'a@external.test' }, { bcc: 'a@external.test' }, { to: ['alice@example.test', 'a@external.test'] }]) {
    await assert.rejects(sender.send({ ...mail, ...recipients }), /Recipient domain not allowed/);
  }
  assert.equal(sent.length, 0);
  await sender.send({ ...mail, bcc: { email: 'bob@EXAMPLE.TEST', name: 'Bob' } });
  assert.equal(sent.length, 1);
});

test('plaintext submission is restricted to loopback with a real secret', () => {
  assert.throws(() => createStalwartTransport({ host: '192.0.2.1', user: 'u@example.test', password: 'p'.repeat(40) }), /loopback/);
  assert.throws(() => createStalwartTransport({ user: 'u@example.test', password: 'short' }), /credentials/);
  createStalwartTransport({ user: 'u@example.test', password: 'p'.repeat(40) }).close();
});

test('partial SMTP results retain temporary failures and treat missing diagnostics as retryable', async () => {
  const mail = { from: 'x@example.test', to: ['a@external.test', 'b@external.test'], subject: 's', text: 't' };
  for (const info of [
    { rejected: ['b@external.test'] },
    { rejected: ['b@external.test'], rejectedErrors: [{ responseCode: 550 }, {}] },
  ]) {
    const sender = createSmtpEmailSender({ transport: { sendMail: async () => info }, domain: 'example.test' });
    await assert.rejects(sender.send(mail), (error) => !/550|rejected/.test(error.message) && /retry later/.test(error.message));
  }
});

test('real SMTP partial delivery preserves 4xx/5xx classification without leaking recipient diagnostics', async () => {
  const { SMTPServer } = await import('smtp-server');
  const password = 'p'.repeat(40), received = [];
  const server = new SMTPServer({
    authOptional: false, allowInsecureAuth: true, disabledCommands: ['STARTTLS'], logger: false,
    onAuth(_auth, _session, callback) { callback(null, { user: 'transport' }); },
    onRcptTo(address, _session, callback) {
      const code = address.address.startsWith('deferred@') ? 451 : address.address.startsWith('refused@') ? 550 : null;
      callback(code ? Object.assign(new Error('private recipient diagnostic'), { responseCode: code }) : null);
    },
    onData(stream, session, callback) {
      stream.resume();
      stream.on('end', () => { received.push(session.envelope.rcptTo.map((item) => item.address)); callback(); });
    },
  });
  await new Promise((accept) => server.listen(0, '127.0.0.1', accept));
  const transport = createStalwartTransport({ port: server.server.address().port, user: 'transport', password });
  try {
    const sender = createSmtpEmailSender({ transport, domain: 'example.test' });
    for (const [to, code] of [
      [['accepted@external.test', 'deferred@external.test'], 451],
      [['accepted@external.test', 'refused@external.test'], 550],
      [['accepted@external.test', 'deferred@external.test', 'refused@external.test'], 451],
      [['deferred@external.test', 'refused@external.test'], 451],
    ]) {
      await assert.rejects(sender.send({ from: 'x@example.test', to, subject: 's', text: 't' }), (error) => {
        assert.match(error.message, new RegExp(`^SMTP ${code}:`));
        assert.ok(!/private|@external/.test(error.message));
        assert.equal(/rejected/.test(error.message), code === 550);
        return true;
      });
    }
    assert.deepEqual(received, Array.from({ length: 3 }, () => ['accepted@external.test']));
  } finally { transport.close(); await new Promise((accept) => server.close(accept)); }
});

test('real SMTP submission authenticates on loopback, strips Bcc and maps server rejections', async () => {
  const { SMTPServer } = await import('smtp-server');
  const password = 'p'.repeat(40), received = [];
  const server = new SMTPServer({
    authOptional: false, allowInsecureAuth: true, disabledCommands: ['STARTTLS'], logger: false,
    onAuth(auth, _session, callback) { callback(auth.username === 'pgmailcryp-transport@example.test' && auth.password === password ? null : new Error('denied'), { user: auth.username }); },
    onRcptTo(address, _session, callback) { callback(address.address.startsWith('refused@') ? Object.assign(new Error('no such user secret'), { responseCode: 550 }) : null); },
    onData(stream, session, callback) { const chunks = []; stream.on('data', (chunk) => chunks.push(chunk)); stream.on('end', () => { received.push({ envelope: session.envelope, raw: Buffer.concat(chunks).toString() }); callback(); }); },
  });
  await new Promise((accept) => server.listen(0, '127.0.0.1', accept));
  const transport = createStalwartTransport({ port: server.server.address().port, user: 'pgmailcryp-transport@example.test', password, name: 'pgmailcryp.example.test' });
  try {
    const sender = createSmtpEmailSender({ transport, domain: 'example.test' });
    const result = await sender.send({ from: 'noreply@example.test', to: ['owner@external.test'], bcc: 'hidden@external.test', subject: 'Réinitialisation', text: 'Lien', html: '<p>Lien</p>' });
    assert.match(result.messageId, /@/);
    assert.deepEqual(received[0].envelope.rcptTo.map((item) => item.address), ['owner@external.test', 'hidden@external.test']);
    assert.ok(!/^bcc:/im.test(received[0].raw)); assert.match(received[0].raw, /^Subject: =\?UTF-8\?/m);
    await assert.rejects(sender.send({ from: 'noreply@example.test', to: 'refused@external.test', subject: 's', text: 't' }), (e) => /^SMTP 550/.test(e.message) && !e.message.includes('secret'));
    const wrong = createSmtpEmailSender({ transport: createStalwartTransport({ port: server.server.address().port, user: 'pgmailcryp-transport@example.test', password: 'q'.repeat(40) }), domain: 'example.test' });
    await assert.rejects(wrong.send({ from: 'noreply@example.test', to: 'owner@external.test', subject: 's', text: 't' }), /^Error: SMTP 5|SMTP 5/);
    assert.equal(received.length, 1);
  } finally { transport.close(); await new Promise((accept) => server.close(accept)); }
});
