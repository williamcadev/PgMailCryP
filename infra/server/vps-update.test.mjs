// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, readFile } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { refreshVpsBundle, updateVps } from './vps-update.mjs';
import { vpsProfiles } from './smtp-transport.mjs';

async function fixture({ wkd = true } = {}) {
  const state = await mkdtemp(join(tmpdir(), 'vps-'));
  await mkdir(join(state, 'network', 'vps'), { recursive: true });
  const key = (n) => Buffer.alloc(32, n).toString('base64');
  const { edge } = vpsProfiles({ publicIPv4: '192.0.2.10', publicInterface: 'eth0', vpsPublicKey: key(2), originPublicKey: key(3) });
  await writeFile(join(state, 'installation.json'), JSON.stringify({ smtpTransport: { mode: 'vps' }, ...(wkd ? { wkd: { enabled: true } } : {}) }));
  await writeFile(join(state, 'network', 'vps', 'smtp-tunnel.json'), JSON.stringify(edge));
  await writeFile(join(state, 'network', 'vps', 'edge-firewall.nft'), 'tcp dport 2222 accept\n');
  return state;
}

test('the refreshed bundle keeps the SSH port and follows the WKD setting', async () => {
  const state = await fixture();
  assert.equal((await refreshVpsBundle(state)).sshPort, 2222);
  const folder = join(state, 'network', 'vps');
  assert.match(await readFile(join(folder, 'edge-firewall.nft'), 'utf8'), /tcp dport 2222 accept/);
  assert.equal(JSON.parse(await readFile(join(folder, 'smtp-tunnel.json'), 'utf8')).wkd, true);
  execFileSync('sh', ['-n', join(folder, 'update.sh')]);
  execFileSync('sh', ['-n', join(folder, 'install.sh')]);
});

test('no SSH access is reported with the command to run elsewhere, and nothing is sent', async () => {
  const state = await fixture();
  const calls = [];
  const run = async (command, args) => { calls.push(args.at(-1)); return { code: 255, out: '', err: 'denied' }; };
  await assert.rejects(updateVps({ state, ssh: 'vps', run }), /No SSH access.*vps-update\.mjs/);
  assert.deepEqual(calls, ['sudo -n true']);
});

test('a rollback on the VPS is reported as a failure', async () => {
  const state = await fixture();
  const run = async (_command, args, input) => {
    if (args.at(-1) === 'sudo -n true') return { code: 0, out: '', err: '' };
    input?.resume();
    return { code: 1, out: 'ROLLED-BACK /var/backups/pgmailcryp-edge-x', err: 'Update failed' };
  };
  await assert.rejects(updateVps({ state, ssh: 'debian@vps', run }), /previous VPS files restored/);
});
