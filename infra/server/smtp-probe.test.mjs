// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:net';
import { probeOutbound, probeInbound, listenForCheck, readBanner } from './smtp-probe.mjs';

const address = async () => '203.0.113.5';
const answers = (port25, control) => async ({ port }) => (port === 25 ? port25 : control);

test('outbound probe separates port 25 filtering from a general outage', async () => {
  const ok = { ok: true, banner: '220 ready' }, timeout = { ok: false, reason: 'timeout' };
  assert.equal((await probeOutbound({ address, banner: answers(ok, timeout) })).status, 'open');
  assert.equal((await probeOutbound({ address, banner: answers(timeout, ok) })).status, 'filtered');
  assert.equal((await probeOutbound({ address, banner: answers(timeout, timeout) })).status, 'unknown');
  const dns = async () => { throw Object.assign(new Error('dns'), { code: 'ENOTFOUND' }); };
  assert.equal((await probeOutbound({ address: dns, banner: answers(timeout, ok) })).status, 'unknown', 'a DNS failure is not filtering');
});

test('inbound check requires the one-time code from this exact server', async () => {
  const listener = await listenForCheck({ bind: '127.0.0.1', port: 0 });
  try {
    assert.equal((await probeInbound({ address: '127.0.0.1', port: listener.port, code: listener.code })).status, 'open');
    assert.equal((await probeInbound({ address: '127.0.0.1', port: listener.port, code: '0'.repeat(16) })).status, 'another-server-answered');
  } finally { await listener.close(); }
  assert.equal((await probeInbound({ address: '127.0.0.1', port: listener.port, code: listener.code })).status, 'unreachable');
  await assert.rejects(probeInbound({ address: 'example.net', code: listener.code }), /IPv4/);
  await assert.rejects(probeInbound({ address: '127.0.0.1' }), /code/);
  await assert.rejects(listenForCheck({}), /IPv4/);
});

test('a TCP connection without an SMTP greeting is never reported as open', async () => {
  const server = createServer((socket) => { socket.on('error', () => {}); });
  await new Promise((accept) => server.listen(0, '127.0.0.1', accept));
  try { assert.deepEqual(await readBanner({ host: '127.0.0.1', port: server.address().port, timeout: 150 }), { ok: false, reason: 'timeout' }); }
  finally { await new Promise((accept) => server.close(accept)); }
});
