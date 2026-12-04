// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { alertsToSend, backupCheck, certificateCheck, diskCheck, exposedPorts, notify } from './doctor.mjs';
import { compareVersions, debianLatest, nodeUpdate, pinnedStalwart, checkVersions } from './versions-check.mjs';
import { pageProblems, snapshotDatabase } from './preflight.mjs';
import { DatabaseSync } from 'node:sqlite';

const hours = (n) => n * 3_600_000;

test('backups: fresh, late, stopped, missing', () => {
  const now = Date.parse('2026-12-03T12:00:00Z');
  const file = (name, age, size = 50_000) => ({ name, mtimeMs: now - hours(age), size });
  assert.equal(backupCheck([file('auto-20261203-042000.pgm', 8)], now).status, 'ok');
  assert.equal(backupCheck([file('auto-20261202-042000.pgm', 33)], now).status, 'warn');
  assert.equal(backupCheck([file('auto-20261201-042000.pgm', 56), file('before-ui-20261203.pgm', 1)], now).status, 'fail');
  assert.equal(backupCheck([file('auto-20261203-042000.pgm', 1, 10)], now).status, 'fail');
  assert.equal(backupCheck([], now).status, 'fail');
});

test('disk thresholds', () => {
  assert.equal(diskCheck('d', { blocks: 100, bavail: 50, bsize: 4096 }).status, 'ok');
  assert.equal(diskCheck('d', { blocks: 100, bavail: 14, bsize: 4096 }).status, 'warn');
  assert.equal(diskCheck('d', { blocks: 100, bavail: 4, bsize: 4096 }).status, 'fail');
});

test('certificates: renewal missed, expiring, wrong name', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'doctor-'));
  try { execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '30', '-subj', '/CN=smtp.example.test', '-addext', 'subjectAltName=DNS:smtp.example.test', '-keyout', join(dir, 'k'), '-out', join(dir, 'c')], { stdio: 'ignore' }); }
  catch { t.skip('openssl unavailable'); return; }
  const pem = await readFile(join(dir, 'c'), 'utf8');
  assert.equal(certificateCheck('c', pem, 'smtp.example.test').status, 'ok');
  assert.equal(certificateCheck('c', pem, 'smtp.example.test', Date.now() + 15 * 86_400_000).status, 'warn');
  assert.equal(certificateCheck('c', pem, 'smtp.example.test', Date.now() + 27 * 86_400_000).status, 'fail');
  assert.equal(certificateCheck('c', pem, 'mail.other.test').status, 'fail');
});

test('ports: only loopback, SMTP and an enabled key directory', () => {
  const compose = (ports) => ({ services: { network: { ports } } });
  assert.deepEqual(exposedPorts(compose(['127.0.0.1:18787:8787', '192.168.1.5:25:25']), {}), []);
  assert.equal(exposedPorts(compose(['192.168.1.5:443:4443']), {}).length, 1);
  assert.deepEqual(exposedPorts(compose(['192.168.1.5:443:4443']), { wkd: { enabled: true } }), []);
  assert.ok(exposedPorts(compose(['0.0.0.0:8443:8443']), { webAccess: { mode: 'tor-only' } }).some((line) => line.includes('Tor')));
  assert.equal(exposedPorts(compose(['8080']), {}).length, 1);
});

test('alerts: on change, on recovery, daily reminder, never twice', () => {
  const report = (items) => ({ results: items.map(([id, status, detail = '']) => ({ id, status, detail })) });
  const now = Date.parse('2026-12-03T12:00:00Z');
  const first = alertsToSend(null, report([['vault', 'fail', 'closed'], ['disk-system', 'ok']]), now);
  assert.equal(first.priority, 'high'); assert.match(first.body, /ÉCHEC vault : closed/);
  const previous = { ...report([['vault', 'fail', 'closed']]), notifiedAt: new Date(now - hours(2)).toISOString() };
  assert.equal(alertsToSend(previous, report([['vault', 'fail', 'closed']]), now), null);
  assert.match(alertsToSend({ ...previous, notifiedAt: new Date(now - hours(25)).toISOString() }, report([['vault', 'fail', 'closed']]), now).body, /vault/);
  const cleared = alertsToSend(previous, report([['vault', 'ok']]), now);
  assert.match(cleared.title, /rétabli/); assert.match(cleared.body, /rétabli vault/);
  assert.equal(alertsToSend(null, report([['backup', 'ok']]), now), null);
});

test('alerts are POSTed in ntfy form, without leaking anything else', async () => {
  let sent;
  await notify({ url: 'https://ntfy.example.test/topic', token: 't' }, { title: 'PgMailCryP : 1 échec', priority: 'high', body: 'ÉCHEC vault' }, async (url, init) => { sent = { url, init }; return { ok: true }; });
  assert.equal(sent.url, 'https://ntfy.example.test/topic');
  assert.equal(sent.init.headers.priority, 'high');
  assert.equal(sent.init.headers.authorization, 'Bearer t');
  assert.equal(sent.init.body, 'ÉCHEC vault');
  await assert.rejects(notify({ url: 'https://x.test' }, { title: 't', priority: 'default', body: '' }, async () => ({ ok: false, status: 403 })));
});

test('versions: comparisons and upstream parsing', async () => {
  assert.ok(compareVersions('v24.12.0', 'v24.9.1') > 0);
  assert.ok(compareVersions('0.4.8.13-1~deb12u1', '0.4.8.12-1') > 0);
  assert.equal(compareVersions('v1.2.1', '1.2.1'), 0);
  assert.equal(pinnedStalwart({ stalwart: 'stalwartlabs/stalwart:v1.2.1@sha256:aa' }), 'v1.2.1');
  const index = [{ version: 'v25.1.0' }, { version: 'v24.13.0', security: true }, { version: 'v24.12.0' }, { version: 'v24.11.0' }];
  assert.deepEqual(nodeUpdate(index, 'v24.11.0'), { component: 'node', current: 'v24.11.0', latest: 'v24.13.0', security: true, behind: true });
  assert.equal(nodeUpdate(index, 'v24.13.0').behind, false);
  assert.equal(debianLatest([{ tor: { oldstable: { '0.4.9.11-0+deb12u1': {} }, 'oldstable-security': { '0.4.9.10-0+deb12u1': {} }, 'oldstable-backports': { '0.4.9.12-1~bpo12+1': {} } } }]), '0.4.9.11-0+deb12u1');
  const replies = {
    'api.github.com': { tag_name: 'v1.3.0', name: 'v1.3.0', body: 'Fixes CVE-2026-1234' },
    'nodejs.org': index,
    'api.ftp-master.debian.org': [{ tor: { oldstable: { '0.4.8.16-1~deb12u1': {} } } }],
  };
  const fetcher = async (url) => ({ ok: true, json: async () => replies[new URL(url).host] });
  const result = await checkVersions({ fetcher, versions: { stalwart: 'stalwartlabs/stalwart:v1.2.1@sha256:aa', node: 'node:24' }, node: 'v24.12.0', tor: '0.4.8.14-1~deb12u1' });
  assert.deepEqual(result.updates.map((item) => [item.component, item.security]), [['stalwart', true], ['node', true], ['tor', true]]);
  const noTor = await checkVersions({ fetcher, versions: { stalwart: 'stalwartlabs/stalwart:v1.3.0@sha256:aa', node: 'node:24' }, node: 'v24.13.0' });
  assert.deepEqual(noTor.updates, []); assert.equal(noTor.components.length, 2);
});

test('preflight: page security headers and a consistent database copy', async () => {
  const headers = (csp, nosniff = 'nosniff') => new Headers({ 'content-security-policy': csp, 'x-content-type-options': nosniff });
  assert.deepEqual(pageProblems(headers("script-src 'self' 'wasm-unsafe-eval' 'nonce-abc'; object-src 'none'")), []);
  assert.ok(pageProblems(headers("script-src 'self' 'unsafe-eval'; object-src 'none'")).length);
  assert.ok(pageProblems(headers('')).length);
  const ok = headers("script-src 'self' 'nonce-abc'; object-src 'none'");
  assert.deepEqual(pageProblems(ok, '<script src="/mode-init.js"></script><script nonce="abc">x</script><script type="application/json">{}</script>'), []);
  assert.deepEqual(pageProblems(ok, '<script>(function(){})()</script>'), ['inline script without nonce']);
  const dir = await mkdtemp(join(tmpdir(), 'preflight-'));
  const live = new DatabaseSync(join(dir, 'live.sqlite'));
  live.exec("PRAGMA journal_mode=WAL; CREATE TABLE t(v); INSERT INTO t VALUES (1),(2);");
  await snapshotDatabase(join(dir, 'live.sqlite'), join(dir, "copy's.sqlite"));
  live.close();
  const copy = new DatabaseSync(join(dir, "copy's.sqlite"), { readOnly: true });
  assert.equal(copy.prepare('SELECT count(*) n FROM t').get().n, 2);
  copy.close();
});

test('settledHealth needs every service and two consecutive healthy reports', async () => {
  const { settledHealth } = await import('./maintenance.mjs');
  const report = (stalwart) => ({ results: [{ id: 'app-health', status: 'ok' }, { id: 'service-stalwart', status: stalwart, detail: stalwart === 'ok' ? 'Up' : 'restarting' }] });
  const sequence = (items) => { let i = 0; return async () => items[Math.min(i++, items.length - 1)]; };
  // A crash loop that shows "running" once between restarts is not healthy.
  assert.deepEqual((await settledHealth(sequence([report('fail'), report('ok'), report('fail'), report('fail')]), '/x/state', { attempts: 4, interval: 0 })).map((item) => item.id), ['service-stalwart']);
  assert.deepEqual(await settledHealth(sequence([report('fail'), report('ok'), report('ok')]), '/x/state', { attempts: 5, interval: 0 }), []);
  assert.deepEqual((await settledHealth(sequence([{ results: [] }]), '/x/state', { attempts: 2, interval: 0 })).map((item) => item.id), ['app-health']);
});
