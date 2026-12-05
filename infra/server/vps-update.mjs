// SPDX-License-Identifier: Apache-2.0
// Brings the dedicated VPS up to date with this source during an upgrade:
// regenerate its bundle from the installation (public keys only), send it over
// SSH, and let update.sh install it, prove the tunnel with a fresh WireGuard
// handshake, or restore the previous files. Needs an SSH login with sudo -n.
//
//   node infra/server/vps-update.mjs --state STATE --ssh USER@HOST [--dry-run]
//   node infra/server/vps-update.mjs --bundle STATE/network/vps --ssh HOST   (bundle copied from the server)
import { spawn } from 'node:child_process';
import { readFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { realpathSync } from 'node:fs';
import { writeVpsBundle } from './smtp-transport.mjs';

/** Rewrite STATE/network/vps from the stored edge profile and SSH port. */
export async function refreshVpsBundle(state) {
  const installation = JSON.parse(await readFile(join(state, 'installation.json'), 'utf8'));
  if (installation.smtpTransport?.mode !== 'vps') return null;
  const folder = join(state, 'network', 'vps');
  const edge = JSON.parse(await readFile(join(folder, 'smtp-tunnel.json'), 'utf8'));
  // The port the firewall keeps open today is the one to keep.
  const sshPort = Number(/tcp dport (\d+) accept/.exec(await readFile(join(folder, 'edge-firewall.nft'), 'utf8'))?.[1] ?? 22);
  const { wkd: _old, ...rest } = edge;
  await writeVpsBundle(state, installation.wkd?.enabled ? { ...rest, wkd: true } : rest, { sshPort });
  return { folder, sshPort };
}

function sh(command, args, input) {
  return new Promise((accept, reject) => {
    const child = spawn(command, args, { stdio: [input ? 'pipe' : 'ignore', 'pipe', 'pipe'] });
    let out = '', err = '';
    child.stdout.on('data', (chunk) => { out += chunk; });
    child.stderr.on('data', (chunk) => { err += chunk; });
    child.once('error', reject);
    child.once('exit', (code) => accept({ code, out: out.trim(), err: err.trim() }));
    if (input) input.pipe(child.stdin);
  });
}

export async function updateVps({ state, bundleDir, ssh, dryRun = false, run = sh }) {
  if (!/^[A-Za-z0-9._-]+(@[A-Za-z0-9._:-]+)?$/.test(ssh ?? '')) throw new Error('--ssh takes USER@HOST or an ssh_config alias');
  const bundle = bundleDir ? { folder: bundleDir } : await refreshVpsBundle(state);
  if (!bundle) return { status: 'not-vps' };
  const files = (await readdir(bundle.folder)).filter((name) => !name.startsWith('.'));
  if (!files.includes('update.sh')) throw new Error('Bundle has no update.sh');
  const options = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15'];
  const access = await run('ssh', [...options, ssh, 'sudo -n true']);
  if (access.code !== 0) throw new Error(`No SSH access with sudo to ${ssh}; update the VPS from a machine that has it: node infra/server/vps-update.mjs --state STATE --ssh HOST`);
  if (dryRun) return { status: 'reachable', files };
  const tar = spawn('tar', [...(process.platform === 'darwin' ? ['--no-xattrs', '--no-mac-metadata'] : []), '-C', bundle.folder, '-cf', '-', ...files], { stdio: ['ignore', 'pipe', 'inherit'], env: { ...process.env, COPYFILE_DISABLE: '1' } });
  // Port of THIS session, so the new firewall is refused if it would close it.
  const remote = 'd=$(mktemp -d) && tar -xf - -C "$d" && sudo -n sh "$d/update.sh" "${SSH_CONNECTION##* }"; c=$?; rm -rf "$d"; exit $c';
  const result = await run('ssh', [...options, ssh, remote], tar.stdout);
  const line = result.out.split('\n').reverse().find((item) => /^(UPDATED|UNCHANGED|ROLLED-BACK|ROLLBACK-UNHEALTHY|REFUSED)/.test(item)) ?? `${result.out}\n${result.err}`.trim().split('\n').pop();
  if (result.code === 0) return { status: /^UNCHANGED/.test(result.out) ? 'unchanged' : 'updated', detail: line };
  throw new Error(`VPS update failed (${line}); ${/ROLLED-BACK/.test(result.out) ? 'previous VPS files restored and the tunnel is up' : 'check the VPS tunnel now'}`);
}

const isMain = (() => { try { return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href; } catch { return false; } })();
if (isMain) {
  const args = process.argv.slice(2);
  const flag = (name) => { const index = args.indexOf(name); return index < 0 ? undefined : args[index + 1]; };
  updateVps({ state: flag('--state'), bundleDir: flag('--bundle'), ssh: flag('--ssh'), dryRun: args.includes('--dry-run') })
    .then((result) => console.log(`VPS : ${result.status}${result.detail ? ` (${result.detail})` : ''}`))
    .catch((error) => { console.error(error.message); process.exitCode = 1; });
}
