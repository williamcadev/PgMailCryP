// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { renderLocalInstall } from '../local/render.mjs';
import { applySend, checkBeforeSend, dkimKeyFile, prepareSend, readSend, saveSend, verifyMailDns } from './smtp-send.mjs';

const profile = { version: 1, domain: 'example.test', webOrigin: 'https://mail.example.test', smtpHostname: 'smtp.example.test', dkimSelector: 'pgmailcryp-rsa-1', publicIPv4: '203.0.113.10', publicIPv6: null, outbound: { mode: 'direct' } };
async function folder(run) {
  const root = await mkdtemp(join(tmpdir(), 'pgmailcryp-send-'));
  try { await run(root); } finally { await rm(root, { recursive: true, force: true }); }
}
const absent = (code = 'ENODATA') => { throw Object.assign(new Error(code), { code }); };

function zone(publicKey, change = {}) {
  const value = { a: ['203.0.113.10'], aaaa: [], ptr: ['smtp.example.test.'], mx: [{ exchange: 'SMTP.example.test', priority: 10 }],
    spf: [['v=spf1 ip4:203.0.113.10 -all']], dkim: [['v=DKIM1; k=rsa; p=' + publicKey.slice(0, 200), publicKey.slice(200)]], dmarc: [['v=DMARC1; p=none']], ...change };
  const list = (items) => (items.length ? items : absent());
  return {
    resolve4: async () => list(value.a), resolve6: async () => list(value.aaaa), reverse: async () => list(value.ptr), resolveMx: async () => list(value.mx),
    resolveTxt: async (name) => list(name === 'example.test' ? value.spf : name.startsWith('_dmarc.') ? value.dmarc : name === 'pgmailcryp-rsa-1._domainkey.example.test' ? value.dkim : absent('ENOTFOUND')),
  };
}

test('preparation keeps one private DKIM key and lists every mail record without opening anything', () => folder(async (state) => {
  assert.equal(await readSend(state), 'off');
  const { publicKey, records } = await prepareSend(state, profile);
  assert.deepEqual(records.map((item) => item.type), ['TXT', 'TXT', 'A', 'TXT', 'MX']);
  assert.ok(records.some((item) => item.content === 'v=spf1 ip4:203.0.113.10 -all'));
  assert.equal((await stat(dkimKeyFile(state))).mode & 0o777, 0o600);
  assert.ok(!(await readFile(join(state, 'smtp-send', 'dns.json'), 'utf8')).includes('PRIVATE'));
  assert.equal(await readSend(state), 'off');
  await saveSend(state, 'on'); assert.equal(await readSend(state), 'on');
  await saveSend(state, 'off'); assert.equal(await readSend(state), 'off');
  assert.equal((await prepareSend(state, profile)).publicKey, publicKey, 'the published key survives closing');
  await assert.rejects(saveSend(state, 'yes'), /Choose/);
  await assert.rejects(prepareSend(state, { ...profile, publicIPv6: '2001:db8::1' }), /IPv6/);
}));

test('DNS must be exact and visible from two independent resolvers', () => folder(async (state) => {
  const { publicKey } = await prepareSend(state, profile);
  const check = (change, servers = ['a', 'b']) => verifyMailDns(profile, publicKey, { servers, create: () => zone(publicKey, change) });
  assert.equal((await check()).verified, true);
  assert.equal((await check({ spf: [['google-site-verification=x'], ['v=spf1 mx ip4:203.0.113.10 ~all']] })).verified, true);
  for (const [change, label] of [
    [{ a: ['198.51.100.1'] }, 'A '], [{ a: ['203.0.113.10', '198.51.100.1'] }, 'A '], [{ aaaa: ['2001:db8::1'] }, 'AAAA '], [{ ptr: ['vps.provider.example'] }, 'PTR '],
    [{ mx: [] }, 'MX '], [{ mx: [{ exchange: 'smtp.example.test' }, { exchange: 'other.example' }] }, 'MX '],
    [{ spf: [] }, 'SPF '], [{ spf: [['v=spf1 ip4:203.0.113.10 -all'], ['v=spf1 -all']] }, 'SPF '], [{ spf: [['v=spf1 ip4:203.0.113.100 -all']] }, 'SPF '], [{ spf: [['v=spf1 ip4:203.0.113.10 +all']] }, 'SPF '],
    [{ dkim: [] }, 'DKIM '], [{ dkim: [['v=DKIM1; k=rsa; p=AAAA']] }, 'DKIM '], [{ dmarc: [] }, 'DMARC '], [{ dmarc: [['v=DMARC1; p=none'], ['v=DMARC1; p=reject']] }, 'DMARC '],
  ]) {
    const result = await check(change);
    assert.equal(result.verified, false, JSON.stringify(change));
    assert.ok(result.missing.some((item) => item.startsWith(label)), `${label}: ${result.missing}`);
  }
  assert.equal((await check({}, ['a'])).verified, false, 'one resolver is not enough');
  const broken = () => absent('ETIMEOUT');
  const mixed = (working) => verifyMailDns(profile, publicKey, { servers: ['a', 'b', 'c'], create: (name) => (working.includes(name) ? zone(publicKey) : { ...zone(publicKey), resolve4: broken }) });
  assert.equal((await mixed(['a', 'c'])).verified, true, 'one unavailable resolver is tolerated');
  assert.equal((await mixed(['a'])).verified, false);
}));

test('opening needs preparation, verified DNS and real outgoing port 25', () => folder(async (state) => {
  const runtime = (status) => ({ execNode: async (source) => { assert.match(source, /probeOutbound\(\)/); return JSON.stringify({ status }); } });
  const good = async () => ({ verified: true, missing: [] });
  await assert.rejects(checkBeforeSend({ state, profile, runtime: runtime('open'), verifyDns: good }), /prepare first/);
  await prepareSend(state, profile);
  await assert.rejects(checkBeforeSend({ state, profile, runtime: runtime('open'), verifyDns: async () => ({ verified: false, missing: ['MX example.test'] }) }), /MX example\.test/);
  await assert.rejects(checkBeforeSend({ state, profile, runtime: runtime('filtered'), verifyDns: good }), /port 25 is filtered/);
  await checkBeforeSend({ state, profile, runtime: runtime('open'), verifyDns: good });
}));

function stalwart({ keep = true } = {}) {
  const calls = [];
  let strategy = {}, staged = false;
  return {
    calls, current: () => JSON.stringify(strategy),
    stage: async () => { staged = true; calls.push('stage'); },
    runtime: { url: 'http://127.0.0.1:1', restart: async () => { calls.push('restart'); } },
    client: async (object, operation, args) => {
      if (object === 'MtaOutboundStrategy' && operation === 'set') {
        const next = args.update.singleton, opens = JSON.stringify(next).includes('pgmailcryp-internet');
        if (opens) assert.ok(staged, 'DKIM is ready before the route opens');
        calls.push(opens ? 'open' : 'close');
        strategy = opens && !keep ? { route: { else: "'mx'" } } : next;
      }
      if (operation === 'get' && object !== 'Domain' && args?.ids?.[0] !== 'singleton') return { list: [] };
      if (operation === 'get') return { list: object === 'MtaOutboundStrategy' ? [{ connection: { else: "'default'" }, ...strategy }] : object === 'MtaStageData' ? [{ dkimSignDomain: { else: 'sender_domain' } }] : [{}] };
      return { created: { reload: {} } };
    },
  };
}

test('the external route opens only after DKIM, and closes again on any doubt', () => folder(async (state) => {
  const run = (fake, mode) => applySend({ state, mode, profile, ...fake, attempts: 1, pause: 0 });
  const off = stalwart();
  assert.deepEqual(await run(off, 'off'), { status: 'off' });
  assert.deepEqual(off.calls, []);
  const prepared = stalwart();
  assert.equal((await run(prepared, 'prepare')).status, 'prepared');
  assert.deepEqual(prepared.calls, ['stage']);
  const open = stalwart();
  assert.equal((await run(open, 'on')).status, 'on');
  assert.deepEqual(open.calls, ['stage', 'open', 'restart']);
  const unsafe = stalwart({ keep: false });
  await assert.rejects(run(unsafe, 'on'), /closed again/);
  assert.deepEqual(unsafe.calls, ['stage', 'open', 'restart', 'close', 'restart']);
  assert.match(unsafe.current(), /pgmailcryp-closed/);
  const failed = stalwart();
  failed.stage = async () => { throw new Error('DKIM failed'); };
  await assert.rejects(run(failed, 'on'), /DKIM failed/);
  assert.deepEqual(failed.calls, [], 'nothing opens without DKIM');
}));

test('the recipient limit is lifted only when sending is on, and reruns keep the choice', () => folder(async (root) => {
  const output = join(root, 'state'), options = { output, domain: 'example.test', https: true };
  const limited = async () => (await readFile(join(output, 'bridge.env'), 'utf8')).includes('BRIDGE_ALLOWED_TO_DOMAINS=example.test');
  await assert.rejects(renderLocalInstall({ ...options, smtpSend: true }), /requires direct or vps/);
  await renderLocalInstall({ ...options, smtpTransport: { mode: 'direct', bindIPv4: '192.168.1.10' } });
  assert.equal(await limited(), true);
  assert.equal((await renderLocalInstall({ ...options, smtpSend: true })).smtpSend, true);
  assert.equal(await limited(), false);
  assert.match(await readFile(join(output, 'bridge.env'), 'utf8'), /BRIDGE_ALLOWED_FROM_DOMAINS=example\.test/);
  assert.equal((await renderLocalInstall(options)).smtpSend, true);
  assert.equal((await renderLocalInstall({ ...options, smtpSend: false })).smtpSend, undefined);
  assert.equal(await limited(), true);
}));
