// SPDX-License-Identifier: Apache-2.0
// Linux Docker only. No host routes, published ports, public DNS or real mail.
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
const exec = promisify(execFile);
const run = async (program, args) => (await exec(program, args, { maxBuffer: 4 * 1024 * 1024 })).stdout.trim();
const docker = (args) => run('docker', args);
const source = fileURLToPath(new URL('../..', import.meta.url));
const fixture = await mkdtemp(join(tmpdir(), 'pgmailcryp-tunnel-'));
const tag = `pgmailcryp-tunnel-${process.pid}`, network = `${tag}-net`;
const containers = ['edge', 'origin', 'outside'].map((role) => `${tag}-${role}`);
const daemonImage = process.env.PGMAILCRYP_TUNNEL_TEST_DAEMON_IMAGE;
const image = process.env.PGMAILCRYP_TUNNEL_TEST_IMAGE ?? 'pgmailcryp-smtp-tunnel-validation';
const node = (role, args) => docker(['exec', `${tag}-${role}`, 'node', ...args]);
const code = (role, script) => node(role, ['--input-type=module', '-e', script]);
let createdNetwork = false;
try {
  await docker(['image', 'inspect', image]);
  const subnet = '203.0.113.0/29';
  // Docker rejects an overlapping network before any container is created.
  await docker(['network', 'create', '--internal', '--subnet', subnet, '--label', 'org.pgmailcryp.disposable=smtp-tunnel', network]); createdNetwork = true;
  await run('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-sha256', '-days', '2', '-subj', '/CN=smtp.example.test', '-addext', 'subjectAltName=DNS:smtp.example.test', '-keyout', join(fixture, 'server.key'), '-out', join(fixture, 'server.crt')]);
  for (const [i, role] of ['edge', 'origin', 'outside'].entries()) {
    await docker(['run', '-d', '--name', `${tag}-${role}`, '--label', 'org.pgmailcryp.disposable=smtp-tunnel', '--network', network, '--ip', `203.0.113.${i + 2}`, '--cap-add', 'NET_ADMIN', ...(role === 'origin' && daemonImage ? ['--cap-drop', 'ALL', '--cap-add', 'DAC_OVERRIDE', '--read-only', '--security-opt', 'no-new-privileges:true', '--tmpfs', '/run:rw,noexec,nosuid,size=1m,mode=755', '--tmpfs', '/tmp:rw,noexec,nosuid,size=1m,mode=1777'] : []), '--sysctl', 'net.ipv4.conf.all.rp_filter=0', '--sysctl', 'net.ipv4.conf.default.rp_filter=0', '--sysctl', `net.ipv4.ip_forward=${role === 'edge' ? 1 : 0}`, '--mount', `type=bind,source=${source},target=/source,readonly`, '--mount', `type=bind,source=${fixture},target=/fixture,readonly`, role === 'origin' && daemonImage ? daemonImage : image, 'node', '-e', 'setInterval(() => {}, 3600000)']);
  }
  const keys = {};
  for (const role of ['edge', 'origin']) keys[role] = await node(role, ['/source/infra/server/smtp-tunnel.mjs', 'keygen', '--key-file', '/tmp/smtp.key']);
  for (const role of ['edge', 'origin']) {
    const profile = { version: 1, role, publicIPv4: '203.0.113.2', publicInterface: 'eth0', edgeAddress: '10.253.25.1', originAddress: '10.253.25.2', port: 51820, peerPublicKey: keys[role === 'edge' ? 'origin' : 'edge'] };
    await code(role, `import {writeFileSync} from 'node:fs'; writeFileSync('/tmp/profile.json', ${JSON.stringify(JSON.stringify(profile))}, {mode:0o600});`);
  }
  const up = (role) => node(role, ['/source/infra/server/smtp-tunnel.mjs', 'up', '--profile', '/tmp/profile.json', '--key-file', '/tmp/smtp.key', ...(role === 'origin' ? ['--application-namespace'] : [])]);
  for (const role of ['edge', 'origin']) { await up(role); await up(role); }
  // The unrelated namespace firewall must survive repeated installation.
  await docker(['exec', `${tag}-origin`, 'nft', 'add', 'table', 'inet', 'unrelated_test']);
  await up('origin');
  await docker(['exec', `${tag}-origin`, 'nft', 'list', 'table', 'inet', 'unrelated_test']);
  for (const role of ['origin', 'outside']) await docker(['exec', '-d', `${tag}-${role}`, 'node', '/source/infra/server/tunnel-fixture.mjs', 'serve']);
  async function probe(role, host) { return JSON.parse(await node(role, ['/source/infra/server/tunnel-fixture.mjs', 'probe', host])); }
  const incoming = await probe('outside', '203.0.113.2');
  assert.equal(incoming.source, '203.0.113.4', 'DNAT must retain the real incoming sender IP');
  assert.match(incoming.protocol, /^TLSv1\.[23]$/);
  const outgoing = await probe('origin', '203.0.113.4');
  assert.equal(outgoing.source, '203.0.113.2', 'outgoing SMTP must use the edge public IP');
  const blockedConnect = (role, host, port) => code(role, `import net from 'node:net'; const s=net.connect({host:${JSON.stringify(host)},port:${port}}); const t=setTimeout(()=>{s.destroy();console.log('blocked')},1000); s.on('error',()=>{clearTimeout(t);console.log('blocked')}); s.on('connect',()=>{clearTimeout(t);s.destroy();process.exitCode=1});`);
  assert.equal(await blockedConnect('edge', '10.253.25.2', 8443), 'blocked', 'SMTP WireGuard peer cannot access webmail');
  assert.equal(await blockedConnect('origin', '10.253.25.1', 22), 'blocked', 'SMTP peer cannot access edge services');
  await docker(['exec', `${tag}-origin`, 'ip', 'link', 'delete', 'pgsmtp0']);
  await assert.rejects(probe('origin', '203.0.113.4'), /failed|unreachable|timeout/i);
  // Even accidental loss of policy routing must not allow residential egress.
  for (const priority of ['11825', '11826']) await docker(['exec', `${tag}-origin`, 'ip', '-4', 'rule', 'del', 'pref', priority]);
  await assert.rejects(probe('origin', '203.0.113.4'), /failed|unreachable|timeout|refused/i);
  await up('origin');
  assert.equal((await probe('origin', '203.0.113.4')).source, '203.0.113.2', 'mail path recovers after tunnel recreation');
  assert.equal((await probe('outside', '203.0.113.2')).source, '203.0.113.4');
  if (daemonImage) {
    const healthArgs = ['/source/infra/server/smtp-tunnel-daemon.mjs', 'health', '--profile', '/tmp/profile.json'];
    await docker(['exec', '-d', `${tag}-origin`, 'node', '/source/infra/server/smtp-tunnel-daemon.mjs', 'serve', '--profile', '/tmp/profile.json', '--key-file', '/tmp/smtp.key']);
    const healthy = async () => {
      for (let attempt = 0; attempt < 40; attempt++) {
        try { await node('origin', healthArgs); return; } catch { await new Promise((accept) => setTimeout(accept, 500)); }
      }
      throw new Error('SMTP daemon did not recover');
    };
    await healthy();
    const signalDaemon = (signal) => code('origin', `import {readFileSync} from 'node:fs'; process.kill(JSON.parse(readFileSync('/run/pgmailcryp-smtp/ready.json','utf8')).pid, ${JSON.stringify(signal)});`);
    await signalDaemon('SIGSTOP');
    await docker(['exec', `${tag}-origin`, 'ip', 'link', 'delete', 'pgsmtp0']);
    await assert.rejects(node('origin', healthArgs), /not ready/);
    await assert.rejects(probe('origin', '203.0.113.4'));
    await signalDaemon('SIGCONT');
    await healthy();
    assert.equal((await probe('origin', '203.0.113.4')).source, '203.0.113.2');
    await signalDaemon('SIGSTOP');
    await docker(['exec', `${tag}-origin`, 'nft', 'add', 'rule', 'inet', 'pgmailcryp_smtp', 'output', 'tcp', 'dport', '2526', 'drop']);
    await assert.rejects(node('origin', healthArgs), /not ready/, 'a stale ready file cannot hide firewall drift');
    await signalDaemon('SIGCONT');
    await healthy();
    assert.equal((await probe('origin', '203.0.113.4')).source, '203.0.113.2');
    console.log('PASS: hardened read-only sidecar, kernel-based health, stale-marker rejection, interface recovery and firewall repair');
  }
  console.log('PASS: bidirectional WireGuard SMTP, verified end-to-end STARTTLS, preserved sender IP, edge SNAT, web isolation, idempotence, retained unrelated firewall, outage kill switch and recovery');
} finally {
  for (const container of containers) await docker(['rm', '-f', container]).catch(() => {});
  if (createdNetwork) await docker(['network', 'rm', network]);
  await rm(fixture, { recursive: true, force: true });
}
