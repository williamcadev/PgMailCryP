// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, writeFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { renderLocalInstall } from './render.mjs';

test('isolated installs require their own domain and retain stable private secrets', async () => {
  const output = await mkdtemp(join(tmpdir(), 'pgmailcryp-config-'));
  try {
    await assert.rejects(renderLocalInstall({ output }), /domain/);
    const metadata = await renderLocalInstall({ output, domain: 'example.net' });
    const secrets = await readFile(join(output, 'secrets.json'), 'utf8');
    await renderLocalInstall({ output, domain: 'example.net' });
    assert.equal(await readFile(join(output, 'secrets.json'), 'utf8'), secrets);
    assert.equal((await stat(join(output, 'secrets.json'))).mode & 0o777, 0o600);
    await assert.rejects(renderLocalInstall({ output, domain: 'another.test' }), /another installation/);
    const compose = JSON.parse(await readFile(join(output, 'compose.json'), 'utf8'));
    assert.deepEqual(Object.keys(compose.services).sort(), ['app', 'bridge', 'network', 'stalwart']);
    assert.ok(compose.services.network.ports.every((port) => port.startsWith('127.0.0.1:')));
    for (const name of ['app', 'bridge', 'stalwart']) assert.equal(compose.services[name].network_mode, 'service:network');
    assert.equal(metadata.domain, 'example.net');
    const other = await renderLocalInstall({ output: join(output, 'second-instance'), domain: 'example.net' });
    assert.notEqual(other.project, metadata.project, 'separate state directories must not share Docker volumes');
    assert.ok((await readFile(join(output, 'bridge.env'), 'utf8')).includes('BRIDGE_RECIPIENT_DOMAINS=example.net'));
    const workerVars = await readFile(join(output, '.dev.vars'), 'utf8');
    assert.ok(workerVars.includes('PGMAILCRYP_DOMAIN="example.net"'));
    assert.ok(workerVars.includes('PGMAILCRYP_INSTALL_MODE="isolated-local-test"'));
    assert.ok(!workerVars.includes('SMTP_RELAY_PASSWORD='));
    for (const worker of ['web', 'inbound', 'jobs']) {
      const config = JSON.parse(await readFile(join(output, `${worker}.json`), 'utf8'));
      assert.ok(!JSON.stringify(config).includes('"remote":true'));
    }
  } finally { await rm(output, { recursive: true, force: true }); }
});

test('fresh installs select native SQLite; existing pilot state cannot switch runtimes implicitly', async () => {
  const output = await mkdtemp(join(tmpdir(), 'pgmailcryp-runtime-'));
  try {
    const fresh = await renderLocalInstall({ output, domain: 'example.net' });
    assert.equal(fresh.runtime, 'node');
    assert.equal(JSON.parse(await readFile(join(output, 'compose.json'), 'utf8')).services.app.build.dockerfile, 'infra/server/Dockerfile');
    await assert.rejects(renderLocalInstall({ output, domain: 'example.net', runtime: 'wrangler' }), /migration/);
    const legacy = join(output, 'legacy');
    await renderLocalInstall({ output: legacy, domain: 'example.net', runtime: 'wrangler' });
    const path = join(legacy, 'installation.json');
    const metadata = JSON.parse(await readFile(path, 'utf8')); delete metadata.runtime;
    await writeFile(path, JSON.stringify(metadata));
    assert.equal((await renderLocalInstall({ output: legacy, domain: 'example.net' })).runtime, 'wrangler');
    await assert.rejects(renderLocalInstall({ output: legacy, domain: 'example.net', runtime: 'node' }), /migration/);
    assert.equal(JSON.parse(await readFile(path, 'utf8')).runtime, 'wrangler');
  } finally { await rm(output, { recursive: true, force: true }); }
});

test('SMTP sidecar preserves namespace isolation and survives a configuration rerun', async () => {
  const output = await mkdtemp(join(tmpdir(), 'pgmailcryp-smtp-sidecar-'));
  try {
    const smtpTunnel = { version: 1, role: 'origin', publicIPv4: '203.0.113.2', edgeAddress: '10.253.25.1', originAddress: '10.253.25.2', port: 51820, peerPublicKey: Buffer.alloc(32, 1).toString('base64') };
    const first = await renderLocalInstall({ output, domain: 'example.test', https: true });
    const original = await readFile(join(output, 'installation.json'));
    await assert.rejects(renderLocalInstall({ output, domain: 'example.test', smtpTunnel }), /ENOENT/);
    assert.deepEqual(await readFile(join(output, 'installation.json')), original);
    const { mkdir, chmod } = await import('node:fs/promises');
    await mkdir(join(output, 'network'), { mode: 0o700 });
    const key = join(output, 'network', 'smtp.key');
    await writeFile(key, Buffer.alloc(32, 2).toString('base64'), { mode: 0o600 });
    await chmod(key, 0o644);
    await assert.rejects(renderLocalInstall({ output, domain: 'example.test', smtpTunnel }), /private/);
    await chmod(key, 0o600);
    await assert.rejects(renderLocalInstall({ output, domain: 'example.test', smtpTunnel: { ...smtpTunnel, role: 'edge', publicInterface: 'ens3' } }), /origin profile/);
    const enabled = await renderLocalInstall({ output, domain: 'example.test', smtpTunnel });
    const again = await renderLocalInstall({ output, domain: 'example.test' });
    assert.deepEqual(again.smtpTunnel, enabled.smtpTunnel);
    assert.equal(again.origin, first.origin);
    const compose = JSON.parse(await readFile(join(output, 'compose.json')));
    assert.ok(compose.services.network.ports.every((port) => port.startsWith('127.0.0.1:')));
    assert.equal(compose.services.network.sysctls['net.ipv4.conf.all.rp_filter'], '0');
    assert.equal(compose.services.tunnel.network_mode, 'service:network');
    assert.equal(compose.services.tunnel.read_only, true);
    assert.deepEqual(compose.services.tunnel.cap_drop, ['ALL']);
    assert.ok(compose.services.tunnel.volumes.every((volume) => volume.endsWith(':/private:ro')));
    for (const name of ['app', 'bridge', 'stalwart']) assert.equal(compose.services[name].depends_on.tunnel.condition, 'service_healthy');
    assert.deepEqual(JSON.parse(await readFile(join(output, 'network', 'smtp-tunnel.json'))), again.smtpTunnel);
    assert.equal((await stat(join(output, 'network', 'smtp-tunnel.json'))).mode & 0o777, 0o600);
  } finally { await rm(output, { recursive: true, force: true }); }
});

test('Stalwart data can live in a chosen private folder beside the state, fixed at first install', async () => {
  const root = await mkdtemp(join(tmpdir(), 'pgmailcryp-vault-'));
  try {
    const output = join(root, 'state'), volumes = join(root, 'volumes');
    await assert.rejects(renderLocalInstall({ output, domain: 'example.net', volumeDir: join(output, 'stalwart') }), /beside the state/);
    const metadata = await renderLocalInstall({ output, domain: 'example.net', volumeDir: volumes });
    assert.equal(metadata.volumeDir, volumes);
    const compose = JSON.parse(await readFile(join(output, 'compose.json'), 'utf8'));
    for (const name of ['stalwart-config', 'stalwart-data']) {
      assert.deepEqual(compose.volumes[name], { driver: 'local', driver_opts: { type: 'none', o: 'bind', device: join(volumes, name) } });
      assert.equal((await stat(join(volumes, name))).mode & 0o777, 0o700);
    }
    assert.ok(!compose.services.app.volumes.some((volume) => volume.startsWith(volumes)), 'the application never mounts Stalwart storage');
    assert.equal((await renderLocalInstall({ output, domain: 'example.net' })).volumeDir, volumes, 'kept on later runs');
    await assert.rejects(renderLocalInstall({ output, domain: 'example.net', volumeDir: join(root, 'other') }), /cannot move/);
    const plain = JSON.parse(await readFile(join((await renderLocalInstall({ output: join(root, 'plain'), domain: 'example.net' })) && join(root, 'plain'), 'compose.json'), 'utf8'));
    assert.deepEqual(plain.volumes, { 'stalwart-config': {}, 'stalwart-data': {} }, 'Docker volumes stay the default');
  } finally { await rm(root, { recursive: true, force: true }); }
});
