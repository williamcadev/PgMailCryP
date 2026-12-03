// SPDX-License-Identifier: Apache-2.0
// One Tor access key per person, each revocable alone. Tor restarts after every
// change so a revoked person also loses the introduction points they knew.
import { spawn } from 'node:child_process';
import { access, readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { addClient, listClients, revokeClient, verifyOnion } from './tor.mjs';

const usage = 'Usage: node infra/server/tor-access.mjs list --state STATE | add NAME --state STATE | revoke NAME --state STATE';

function restartTor(state) {
  return new Promise((accept, reject) => {
    const child = spawn('docker', ['compose', '-f', join(state, 'compose.json'), 'restart', 'tor'], { stdio: ['ignore', 'ignore', 'inherit'] });
    child.once('error', reject);
    child.once('exit', (code) => (code === 0 ? accept() : reject(new Error(`Tor restart failed (${code})`))));
  });
}

async function installation(state) {
  const locked = await access(join(state, '.maintenance-lock')).then(() => true, (error) => { if (error.code === 'ENOENT') return false; throw error; });
  if (locked) throw new Error('A backup, upgrade or restore is in progress; retry once it is finished');
  const metadata = JSON.parse(await readFile(join(state, 'installation.json'), 'utf8'));
  if (metadata.webAccess?.mode !== 'tor-only') throw new Error('This installation does not use Tor web access');
  return metadata;
}

export async function main(args = process.argv.slice(2), { restart = restartTor, verify = verifyOnion, log = console.log } = {}) {
  const [command, ...rest] = args;
  const index = rest.indexOf('--state');
  if (index < 0 || !rest[index + 1]) throw new Error(usage);
  const state = resolve(rest[index + 1]);
  const name = rest.filter((_, position) => position !== index && position !== index + 1)[0];
  const { project } = await installation(state);
  const image = `${project}:tor`;
  if (command === 'list' && !name) {
    const names = await listClients(state);
    log(names.length ? `Clés d'accès Tor actives, en plus de la tienne :\n${names.map((item) => `- ${item}`).join('\n')}` : 'Aucune autre clé d\'accès Tor : seule la tienne est active.');
    return names;
  }
  if (command === 'add' && name) {
    const { accessKey, accessKeyFile } = await addClient(state, name);
    await restart(state);
    log('Tor redémarre ; vérification de la nouvelle clé par le réseau Tor (jusqu\'à 10 minutes)…');
    await verify({ state, image, accessKey });
    log(`Clé de « ${name} » active et vérifiée par Tor. Elle est dans ${accessKeyFile}.\nRemets-la à cette personne seulement, par un canal privé. Pour la retirer : revoke ${name}.`);
    return { name, accessKeyFile };
  }
  if (command === 'revoke' && name) {
    const { revokedKey } = await revokeClient(state, name);
    await restart(state);
    log('Tor redémarre ; vérification par le réseau Tor que la clé retirée est refusée (jusqu\'à 10 minutes)…');
    await verify({ state, image, refusedKey: revokedKey });
    log(`Clé de « ${name} » retirée : Tor la refuse, ta propre clé fonctionne toujours. Son compte webmail existe encore.`);
    return { name };
  }
  throw new Error(usage);
}

if (process.argv[1] && import.meta.url === pathToFileURL((await import('node:fs').then((fs) => { try { return fs.realpathSync(process.argv[1]); } catch { return process.argv[1]; } }))).href) main().catch((error) => { console.error(error.message); process.exitCode = 1; });
