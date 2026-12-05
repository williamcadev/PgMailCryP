// SPDX-License-Identifier: Apache-2.0
import { spawn } from 'node:child_process';
import { mkdir, readFile, readdir, writeFile, cp, rm, mkdtemp, access } from 'node:fs/promises';
import { resolve, join, dirname, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { randomBytes } from 'node:crypto';
import { sealArchive, openArchive, recoveryKey } from './archive.mjs';
import { renderLocalInstall } from '../local/render.mjs';

function run(command, args, capture = false) {
  return new Promise((accept, reject) => {
    const child = spawn(command, args, { stdio: ['ignore', capture ? 'pipe' : 'inherit', 'inherit'] });
    let output = ''; if (capture) child.stdout.on('data', (chunk) => { output += chunk; });
    child.once('error', reject);
    child.once('exit', (code) => code === 0 ? accept(output.trim()) : reject(new Error(`${command} failed (${code}); installation data retained`)));
  });
}
const docker = (state, args, capture = false) => run('docker', ['compose', '-f', join(state, 'compose.json'), ...args], capture);
const usesTor = (installation) => installation.webAccess?.mode === 'tor-only';
function outside(path, state) { if (path === state || path.startsWith(state + sep)) throw new Error('Keep the backup and recovery key outside the installation state directory'); }
async function absent(path) { try { await access(path); } catch (error) { if (error.code === 'ENOENT') return; throw error; } throw new Error('Destination already exists; refusing to overwrite'); }

export async function backup({ state, output, keyFile }) {
  state = resolve(state); output = resolve(output); keyFile = resolve(keyFile);
  outside(output, state); outside(keyFile, state); await absent(output);
  const key = await recoveryKey(keyFile);
  const installation = JSON.parse(await readFile(join(state, 'installation.json'), 'utf8'));
  if (installation.runtime !== 'node') throw new Error('This backup command currently supports native installations only');
  const lock = join(state, '.maintenance-lock');
  await mkdir(lock, { mode: 0o700 });
  let stage; const stopped = [];
  try {
    await writeFile(join(lock, 'operation.json'), JSON.stringify({ operation: 'backup', pid: process.pid, started: new Date().toISOString() }), { mode: 0o600 });
    const services = JSON.parse('[' + (await docker(state, ['ps', '--format', 'json'], true)).split('\n').filter(Boolean).join(',') + ']');
    for (const name of ['app', 'bridge', 'stalwart', ...(installation.smtpTunnel ? ['tunnel'] : []), ...(usesTor(installation) ? ['tor'] : [])]) if (!services.some((item) => item.Service === name && item.State === 'running')) throw new Error('Backup requires app, bridge, Stalwart and the selected Tor or tunnel service running; restore their normal state first');
    const appId = await docker(state, ['ps', '-q', 'app'], true);
    const appImage = await run('docker', ['inspect', '--format', '{{.Image}}', appId], true);
    const tunnelId = installation.smtpTunnel ? await docker(state, ['ps', '-q', 'tunnel'], true) : undefined;
    const tunnelImage = tunnelId ? await run('docker', ['inspect', '--format', '{{.Image}}', tunnelId], true) : undefined;
    const torId = usesTor(installation) ? await docker(state, ['ps', '-q', 'tor'], true) : undefined;
    const torImage = torId ? await run('docker', ['inspect', '--format', '{{.Image}}', torId], true) : undefined;
    stage = await mkdtemp(join(dirname(output), '.pgmailcryp-snapshot-'));
    // Stop SMTP acceptance first, then the bridge, then the application. Services
    // already stopped by a partial failure are always restarted in finally.
    for (const name of [...(torId ? ['tor'] : []), 'stalwart', 'bridge', 'app']) { stopped.push(name); await docker(state, ['stop', '-t', '40', name]); }
    await docker(state, ['cp', 'app:/runtime', join(stage, 'state')]);
    await rm(join(stage, 'state', '.maintenance-lock'), { recursive: true, force: true });
    // The published key directory is derived from the database (the application
    // rewrites it after start) and holds a symbolic link the archive refuses.
    await rm(join(stage, 'state', 'wkd'), { recursive: true, force: true });
    await docker(state, ['cp', 'stalwart:/etc/stalwart', join(stage, 'stalwart-config')]);
    await docker(state, ['cp', 'stalwart:/var/lib/stalwart', join(stage, 'stalwart-data')]);
    const versions = JSON.parse(await readFile(new URL('../local/versions.json', import.meta.url), 'utf8'));
    await writeFile(join(stage, 'snapshot.json'), JSON.stringify({ version: 1, created: new Date().toISOString(), installation, appImage, ...(tunnelImage ? { tunnelImage } : {}), ...(torImage ? { torImage } : {}), versions }), { mode: 0o600 });
    // Release the outage before the potentially lengthy encryption step. The
    // copied snapshot is now independent of all live writers.
    await docker(state, ['start', 'app', 'bridge', 'stalwart', ...(torId ? ['tor'] : [])]); stopped.length = 0;
    const verifier = fileURLToPath(new URL('./verify.mjs', import.meta.url));
    await run('docker', ['run', '--rm', '--network', 'none', '--mount', `type=bind,source=${join(stage, 'state')},target=/runtime`, '--mount', `type=bind,source=${verifier},target=/verify.mjs,readonly`, appImage, 'node', '/verify.mjs']);
    const sealed = await sealArchive(stage, output, key);
    // Image IDs only (no data): lets cleanup keep every image a retained backup needs.
    await writeFile(`${output}.images.json`, JSON.stringify({ appImage, ...(tunnelImage ? { tunnelImage } : {}), ...(torImage ? { torImage } : {}) }), { mode: 0o600 });
    return { ...sealed, appImage };
  } finally {
    try { if (stopped.length) await docker(state, ['start', ...stopped.reverse()]); }
    finally { if (stage) await rm(stage, { recursive: true, force: true }); await rm(lock, { recursive: true, force: true }); }
  }
}

export async function restore({ input, state, keyFile, port, certFile, tlsKeyFile, smtpBind, renewLocalTls = false, volumeDir, rebuildMissing = false }) {
  input = resolve(input); state = resolve(state); keyFile = resolve(keyFile);
  await absent(state); outside(input, state); outside(keyFile, state);
  const key = await recoveryKey(keyFile);
  const stage = await mkdtemp(join(dirname(state), '.pgmailcryp-restore-'));
  let published = false;
  try {
    await openArchive(input, join(stage, 'snapshot'), key);
    const snapshot = join(stage, 'snapshot');
    const metadata = JSON.parse(await readFile(join(snapshot, 'snapshot.json'), 'utf8'));
    if (metadata.version !== 1 || metadata.installation?.runtime !== 'node' || !/^sha256:[a-f0-9]{64}$/.test(metadata.appImage)) throw new Error('Unsupported installation snapshot');
    if (smtpBind && metadata.installation.smtpTransport?.mode !== 'direct') throw new Error('--smtp-bind only changes the server address of a direct SMTP snapshot');
    if (metadata.installation.smtpTunnel && !/^sha256:[a-f0-9]{64}$/.test(metadata.tunnelImage ?? '')) throw new Error('Snapshot is missing its exact SMTP tunnel image');
    if (usesTor(metadata.installation) && !/^sha256:[a-f0-9]{64}$/.test(metadata.torImage ?? '')) throw new Error('Snapshot is missing its exact Tor image');
    const versions = JSON.parse(await readFile(new URL('../local/versions.json', import.meta.url), 'utf8'));
    if (JSON.stringify(metadata.versions) !== JSON.stringify(versions)) throw new Error('Restore using the source version of PgMailCryP before upgrading');
    // Prefer the exact images of the snapshot. When one is gone (pruned, other
    // host), --rebuild-missing-images builds it from this source instead: the
    // release pins are identical (checked above) and the database refuses any
    // migration it does not know (hash-locked), so data cannot be misread.
    const present = (id) => run('docker', ['image', 'inspect', id], true).then(() => true, () => false);
    const missing = [];
    for (const [service, id] of [['app', metadata.appImage], ...(metadata.installation.smtpTunnel ? [['tunnel', metadata.tunnelImage]] : []), ...(usesTor(metadata.installation) ? [['tor', metadata.torImage]] : [])]) if (!await present(id)) missing.push(service);
    if (missing.length && !rebuildMissing) throw new Error(`Exact image(s) missing for ${missing.join(', ')}; load them (docker load) or rerun with --rebuild-missing-images to build them from this source`);
    // A chosen Stalwart folder must start empty, like new Docker volumes.
    if (volumeDir) for (const name of ['stalwart-config', 'stalwart-data']) {
      const entries = await readdir(join(resolve(volumeDir), name)).catch((error) => { if (error.code === 'ENOENT') return []; throw error; });
      if (entries.length) throw new Error('The Stalwart storage folder is not empty; restore into empty storage');
    }
    await mkdir(state, { mode: 0o700 }); published = true;
    await cp(join(snapshot, 'state'), state, { recursive: true, force: false, errorOnExist: true });
    await rm(join(state, 'installation.json'));
    const installation = await renderLocalInstall({ domain: metadata.installation.domain, output: state, port: port ?? metadata.installation.port, runtime: 'node', tlsMode: metadata.installation.tls?.mode, webAccess: metadata.installation.webAccess, smtpSend: metadata.installation.smtpSend, registration: metadata.installation.registration, volumeDir, smtpTunnel: metadata.installation.smtpTunnel, smtpTransport: smtpBind ? { mode: 'direct', bindIPv4: smtpBind } : metadata.installation.smtpTransport, origin: metadata.installation.tls?.mode === 'provided' ? metadata.installation.origin : undefined, certFile, keyFile: tlsKeyFile, renewLocalTls });
    await rm(join(state, 'setup-url.txt'), { force: true });
    if (installation.project === metadata.installation.project) throw new Error('Restore must use a distinct installation directory');
    if (missing.length) {
      console.log(`Building ${missing.join(', ')} from this source (exact snapshot image unavailable)`);
      await docker(state, ['build', ...missing]);
    }
    if (!missing.includes('app')) await run('docker', ['tag', metadata.appImage, `${installation.project}:local`]);
    if (installation.smtpTunnel && !missing.includes('tunnel')) await run('docker', ['tag', metadata.tunnelImage, `${installation.project}:smtp-tunnel`]);
    if (usesTor(installation) && !missing.includes('tor')) await run('docker', ['tag', metadata.torImage, `${installation.project}:tor`]);
    const appImage = missing.includes('app') ? await run('docker', ['image', 'inspect', '--format', '{{.Id}}', `${installation.project}:local`], true) : metadata.appImage;
    await docker(state, ['create', 'network', ...(installation.smtpTunnel ? ['tunnel'] : []), 'app', 'bridge', 'stalwart', ...(usesTor(installation) ? ['tor'] : [])]);
    // Empty new volumes only: no existing installation or volume is replaced.
    await docker(state, ['cp', `${join(snapshot, 'stalwart-config')}/.`, 'stalwart:/etc/stalwart']);
    await docker(state, ['cp', `${join(snapshot, 'stalwart-data')}/.`, 'stalwart:/var/lib/stalwart']);
    // docker cp creates root-owned files in the container. Stalwart runs as an
    // unprivileged image user, whose numeric identity comes from that same image.
    const uid = Number(await run('docker', ['run', '--rm', '--network', 'none', '--entrypoint', 'id', versions.stalwart, '-u'], true));
    const gid = Number(await run('docker', ['run', '--rm', '--network', 'none', '--entrypoint', 'id', versions.stalwart, '-g'], true));
    if (!Number.isSafeInteger(uid) || !Number.isSafeInteger(gid) || uid <= 0 || gid <= 0) throw new Error('Cannot determine unprivileged Stalwart volume owner');
    const container = await docker(state, ['ps', '-a', '-q', 'stalwart'], true);
    const ownership = `const fs=require('node:fs');function visit(p){const s=fs.lstatSync(p);if(s.isSymbolicLink())throw Error('Unexpected volume link');if(s.isDirectory())for(const n of fs.readdirSync(p))visit(p+'/'+n);fs.chownSync(p,${uid},${gid});}visit('/etc/stalwart');visit('/var/lib/stalwart');`;
    await run('docker', ['run', '--rm', '--network', 'none', '--user', '0', '--volumes-from', container, appImage, 'node', '-e', ownership]);
    const verifier = fileURLToPath(new URL('./verify.mjs', import.meta.url));
    await run('docker', ['run', '--rm', '--network', 'none', '--mount', `type=bind,source=${state},target=/runtime`, '--mount', `type=bind,source=${verifier},target=/verify.mjs,readonly`, appImage, 'node', '/verify.mjs']);
    await writeFile(join(state, 'restore.json'), JSON.stringify({ version: 1, restored: new Date().toISOString(), sourceCreated: metadata.created, status: 'stopped-integrity-verified' }), { mode: 0o600 });
    return installation;
  } catch (error) {
    if (published) console.error('Restore incomplete; destination retained for inspection. Do not start it until verified.');
    throw error;
  } finally { await rm(stage, { recursive: true, force: true }); }
}

/**
 * Open an encrypted backup into a scratch folder next to it (inside the
 * vault), check every database and stored object without network access,
 * and record the result for `doctor` and the monitor. Nothing is restored.
 */
export async function verifyBackup({ input, keyFile, record = true }) {
  input = resolve(input); keyFile = resolve(keyFile);
  const key = await recoveryKey(keyFile);
  const stage = await mkdtemp(join(dirname(input), '.pgmailcryp-verify-'));
  const result = { version: 1, at: new Date().toISOString(), backup: input.split(sep).pop(), ok: false };
  try {
    await openArchive(input, join(stage, 'snapshot'), key);
    const snapshot = join(stage, 'snapshot');
    const metadata = JSON.parse(await readFile(join(snapshot, 'snapshot.json'), 'utf8'));
    if (metadata.version !== 1 || !metadata.installation?.domain) throw new Error('Unsupported snapshot');
    for (const name of ['stalwart-config', 'stalwart-data', 'state/secrets.json', 'state/native/mail.sqlite']) await access(join(snapshot, name));
    // The release's pinned Node image, not the application image: the check
    // must still work after older application images were pruned.
    const versions = JSON.parse(await readFile(new URL('../local/versions.json', import.meta.url), 'utf8'));
    const verifier = fileURLToPath(new URL('./verify.mjs', import.meta.url));
    const output = await run('docker', ['run', '--rm', '--network', 'none', '--read-only', '--tmpfs', '/tmp', '--mount', `type=bind,source=${join(snapshot, 'state')},target=/runtime`, '--mount', `type=bind,source=${verifier},target=/verify.mjs,readonly`, versions.node, 'node', '/verify.mjs'], true);
    const verified = JSON.parse(output.split('\n').filter(Boolean).pop());
    const exactImage = await run('docker', ['image', 'inspect', metadata.appImage], true).then(() => true, () => false);
    Object.assign(result, { ok: verified.status === 'verified', created: metadata.created, objects: verified.objects, counts: verified.counts, exactImage });
    return result;
  } catch (error) {
    result.error = String(error.message).slice(0, 200);
    return result;
  } finally {
    await rm(stage, { recursive: true, force: true });
    if (record) {
      const path = join(dirname(input), '.last-restore-test.json');
      await writeFile(`${path}.next`, JSON.stringify(result), { mode: 0o600 });
      await (await import('node:fs/promises')).rename(`${path}.next`, path);
    }
  }
}

const RECOVERY = 'pgmailcryp-recovery';
const CONFIG_FILES = ['compose.json', 'installation.json', 'bridge.env', '.dev.vars', 'web.json', 'inbound.json', 'jobs.json', 'stalwart-inbound.json'];

async function images(state, installation) {
  const found = {};
  for (const service of ['app', 'tunnel', 'tor']) {
    const id = await docker(state, ['ps', '-q', service], true).catch(() => '');
    if (id) found[service] = await run('docker', ['inspect', '--format', '{{.Image}}', id], true);
  }
  if (!found.app) throw new Error('The application is not running; upgrade needs a working installation to fall back to');
  return found;
}

/** Image IDs that retained backups name in their sidecar files. */
export async function imagesNeededByBackups(folder) {
  const ids = [];
  for (const name of await readdir(folder).catch(() => [])) {
    if (!name.endsWith('.pgm.images.json')) continue;
    try { if ((await access(join(folder, name.slice(0, -'.images.json'.length)).then(() => true, () => false)))) ids.push(...Object.values(JSON.parse(await readFile(join(folder, name), 'utf8')))); } catch { /* unreadable sidecar: ignored */ }
  }
  return ids.filter((id) => typeof id === 'string');
}

/** Keep the newest `keep` recovery tags of each service; never one in use
 * or needed to restore a retained backup. */
export async function pruneRecovery({ keep = 3, inUse = [], backups } = {}) {
  if (backups) inUse = [...inUse, ...await imagesNeededByBackups(backups)];
  const listing = await run('docker', ['images', RECOVERY, '--format', '{{.Tag}} {{.ID}} {{.CreatedAt}}'], true).catch(() => '');
  const rows = listing.split('\n').filter(Boolean).map((line) => { const [tag, id, ...date] = line.split(' '); return { tag, id, created: Date.parse(date.slice(0, 2).join('T') + 'Z') || 0 }; });
  const removed = [];
  for (const service of ['app', 'local', 'tunnel', 'tor']) {
    const mine = rows.filter((row) => row.tag.startsWith(`${service}-`)).sort((a, b) => b.created - a.created || (a.tag < b.tag ? 1 : -1));
    for (const row of mine.slice(keep)) {
      if (inUse.some((id) => id.replace('sha256:', '').startsWith(row.id))) continue;
      await run('docker', ['rmi', `${RECOVERY}:${row.tag}`], true).then(() => removed.push(row.tag), () => {});
    }
  }
  // Build cache grows by gigabytes per build; keep a bounded amount.
  await run('docker', ['builder', 'prune', '-f', '--keep-storage', '8GB'], true).catch(() => run('docker', ['builder', 'prune', '-f', '--reserved-space', '8GB'], true)).catch(() => {});
  return removed;
}

/**
 * Copy, replace or remove application data as root inside a throwaway
 * container without network: the services write their files as root (or as
 * Stalwart's user), which the administrator account cannot read. `cp -a`
 * keeps owners and modes so a rollback restores them exactly.
 */
async function asRoot(script, mounts) {
  const versions = JSON.parse(await readFile(new URL('../local/versions.json', import.meta.url), 'utf8'));
  await run('docker', ['run', '--rm', '--network', 'none', '--user', '0', '--entrypoint', 'sh',
    ...mounts.flatMap(([source, target, readonly, type = 'bind']) => ['--mount', `type=${type},source=${source},target=${target}${readonly ? ',readonly' : ''}`]),
    versions.node, '-c', script], true);
}
async function copyTree(from, to) {
  await mkdir(dirname(to), { recursive: true, mode: 0o700 });
  await asRoot(`rm -rf "/to/${to.split(sep).pop()}" && cp -a /from "/to/${to.split(sep).pop()}"`, [[from, '/from', true], [dirname(to), '/to']]);
}
async function removeTree(path) { await asRoot(`rm -rf "/parent/${path.split(sep).pop()}"`, [[dirname(path), '/parent']]); }
// Named Docker volumes (no volumeDir): copied by a root container that mounts
// them, so Stalwart's files keep their owner (docker cp gives them to the caller).
async function volumeToTree(volume, to) {
  await mkdir(dirname(to), { recursive: true, mode: 0o700 });
  await asRoot(`rm -rf "/to/${to.split(sep).pop()}" && cp -a /from "/to/${to.split(sep).pop()}"`, [[volume, '/from', true, 'volume'], [dirname(to), '/to']]);
}
async function treeToVolume(from, volume) {
  await asRoot('find /to -mindepth 1 -delete && cp -a /from/. /to/', [[from, '/from', true], [volume, '/to', false, 'volume']]);
}

/**
 * Every service running and the application ready, on two consecutive
 * reports: a crash-looping container can look "running" for a moment.
 */
export async function settledHealth(diagnose, state, { attempts = 30, interval = 2000 } = {}) {
  let streak = 0, last = [];
  for (let attempt = 0; attempt < attempts; attempt++) {
    const report = await diagnose({ state, mount: dirname(state), offline: true, skipVault: true });
    last = report.results.filter((item) => item.status === 'fail' && /^(service-|app-health|ports|tor|installation)/.test(item.id));
    if (!report.results.some((item) => item.id === 'app-health' && item.status === 'ok')) last.push({ id: 'app-health', detail: 'not confirmed ready' });
    streak = last.length ? 0 : streak + 1;
    if (streak >= 2) return [];
    await new Promise((accept) => setTimeout(accept, interval));
  }
  return last;
}

/**
 * Upgrade to the source folder `source` (default: this one):
 *   1. tag the running images as recovery images;
 *   2. encrypted backup (verified);
 *   3. stop the services and copy databases, Stalwart storage and config;
 *   4. run the new installer (same domain, port and state);
 *   5. check health with doctor's local checks;
 *   6. on success switch the stable source link; on any failure put back the
 *      copies and the previous images, start them, and say so.
 */
export async function upgrade(options) {
  const state = resolve(options.state);
  const source = resolve(options.source ?? fileURLToPath(new URL('../..', import.meta.url)));
  const installation = JSON.parse(await readFile(join(state, 'installation.json'), 'utf8'));
  if (installation.runtime !== 'node') throw new Error('Upgrade supports native installations only');
  await access(join(source, 'infra/local/install.mjs'));
  // A complete disposable installation of the new source must pass first.
  // Say it now, not after the backup and the outage: a build needs memory.
  const { requireMemory, availableMemory, BUILD_MIN_MB } = await import(pathToFileURL(join(source, 'infra/server/memory-guard.mjs')).href);
  console.log(`Mémoire disponible : ${await availableMemory() ?? 'inconnue'} MiB (minimum ${BUILD_MIN_MB} MiB pour construire).`);
  const prebuilt = options.images ?? {};
  // Images built elsewhere need no build here, so no memory check for one.
  if (!prebuilt.app) await requireMemory();
  let appImage = prebuilt.app ? { id: prebuilt.app } : undefined;
  if (!options.skipPreflight) {
    const { preflight, PREFLIGHT_IMAGE } = await import(pathToFileURL(join(source, 'infra/server/preflight.mjs')).href);
    const tested = await preflight({ state, source, reuse: !prebuilt.app, appImage: prebuilt.app });
    if (tested.appImage && !prebuilt.app) appImage = { id: tested.appImage, tag: PREFLIGHT_IMAGE };
  }
  const stamp = new Date().toISOString().replace(/[-:]/g, '').replace(/\..*/, '').replace('T', '-');
  const previous = await images(state, installation);
  for (const [service, id] of Object.entries(previous)) await run('docker', ['tag', id, `${RECOVERY}:${service === 'app' ? 'local' : service}-before-upgrade-${stamp}`]);
  console.log(`Recovery images tagged ${RECOVERY}:*-before-upgrade-${stamp}`);
  const recovery = await backup(options);
  console.log(`Encrypted backup verified: ${resolve(options.output)}`);
  const rollback = join(state, '..', `.upgrade-rollback-${stamp}`);
  const volumeDir = installation.volumeDir;
  const tor = usesTor(installation);
  await mkdir(rollback, { mode: 0o700 });
  // The daily routine and the monitor skip their work while this exists.
  const upgradeLock = join(state, '..', '.upgrade-in-progress');
  await writeFile(upgradeLock, JSON.stringify({ pid: process.pid, started: new Date().toISOString(), rollback }), { flag: 'wx', mode: 0o600 });
  let installed = false;
  try {
    for (const name of [...(tor ? ['tor'] : []), ...(installation.wkd ? ['wkd'] : []), 'stalwart', 'bridge', 'app']) await docker(state, ['stop', '-t', '40', name]).catch(() => {});
    await copyTree(join(state, 'native'), join(rollback, 'native'));
    await copyTree(join(state, 'bridge-state'), join(rollback, 'bridge-state'));
    for (const file of CONFIG_FILES) await cp(join(state, file), join(rollback, file)).catch((error) => { if (error.code !== 'ENOENT') throw error; });
    if (volumeDir) for (const name of ['stalwart-config', 'stalwart-data']) await copyTree(join(volumeDir, name), join(rollback, name));
    else for (const name of ['stalwart-config', 'stalwart-data']) await volumeToTree(`${installation.project}_${name}`, join(rollback, name));
    await run('node', [join(source, 'infra/local/install.mjs'), '--domain', installation.domain, '--port', String(installation.port), '--state', state, ...(appImage ? ['--app-image', appImage.id] : []), ...(prebuilt.tunnel ? ['--tunnel-image', prebuilt.tunnel] : []), ...(prebuilt.tor ? ['--tor-image', prebuilt.tor] : [])]);
    installed = true;
    const { diagnose } = await import(pathToFileURL(join(source, 'infra/server/doctor.mjs')).href);
    const broken = await settledHealth(diagnose, state, { attempts: 20 });
    if (broken.length) throw new Error(`after install: ${broken.map((item) => `${item.id} ${item.detail}`).join('; ')}`);
    if (options.link) {
      const link = resolve(options.link), temporary = `${link}.next-${stamp}`;
      await (await import('node:fs/promises')).symlink(source, temporary);
      await (await import('node:fs/promises')).rename(temporary, link);
    }
    // The VPS gets the same source's tunnel files, with its own rollback.
    let vps;
    if (installation.smtpTransport?.mode === 'vps') {
      const { refreshVpsBundle, updateVps } = await import(pathToFileURL(join(source, 'infra/server/vps-update.mjs')).href);
      if (options.vpsSsh) vps = await updateVps({ state, ssh: options.vpsSsh }).catch((error) => ({ status: 'failed', detail: error.message }));
      else { await refreshVpsBundle(state); vps = { status: 'bundle-refreshed', detail: `send it with: node infra/server/vps-update.mjs --bundle ${join(state, 'network', 'vps')} --ssh VPS` }; }
      console.log(`VPS : ${vps.status}${vps.detail ? ` — ${vps.detail}` : ''}`);
    }
    const removed = await pruneRecovery({ keep: options.keep ?? 3, inUse: [...Object.values(await images(state, installation)), recovery.appImage], backups: dirname(resolve(options.output)) });
    await writeFile(join(state, 'upgrade.json'), JSON.stringify({ version: 2, upgraded: new Date().toISOString(), source, backup: resolve(options.output), previousImages: previous, status: 'upgraded-local-checks-passed' }), { mode: 0o600 });
    await removeTree(rollback);
    await rm(upgradeLock, { force: true });
    if (appImage?.tag) await run('docker', ['image', 'rm', appImage.tag]).catch(() => {});
    return { status: 'upgraded', backup: recovery, removed, vps };
  } catch (error) {
    console.error(`Upgrade failed: ${error.message}. Rolling back to the previous version…`);
    try {
      await docker(state, ['down', '--remove-orphans']).catch(() => {});
      for (const file of CONFIG_FILES) await cp(join(rollback, file), join(state, file)).catch((cause) => { if (cause.code !== 'ENOENT') throw cause; });
      await copyTree(join(rollback, 'native'), join(state, 'native'));
      await copyTree(join(rollback, 'bridge-state'), join(state, 'bridge-state'));
      const project = JSON.parse(await readFile(join(state, 'installation.json'), 'utf8')).project;
      for (const [service, id] of Object.entries(previous)) await run('docker', ['tag', id, `${project}:${service === 'app' ? 'local' : service === 'tunnel' ? 'smtp-tunnel' : 'tor'}`]);
      if (volumeDir) for (const name of ['stalwart-config', 'stalwart-data']) await copyTree(join(rollback, name), join(volumeDir, name));
      await docker(state, ['create', '--no-build', 'stalwart']);
      if (!volumeDir) for (const name of ['stalwart-config', 'stalwart-data']) await treeToVolume(join(rollback, name), `${project}_${name}`);
      await docker(state, ['up', '-d', '--no-build']);
      const { diagnose } = await import('./doctor.mjs');
      const stillBroken = await settledHealth(diagnose, state);
      if (stillBroken.length) throw new Error(`previous version restarted but is not healthy: ${stillBroken.map((item) => `${item.id} ${item.detail}`).join('; ')}`);
      await writeFile(join(state, 'upgrade.json'), JSON.stringify({ version: 2, failed: new Date().toISOString(), source, error: String(error.message).slice(0, 300), status: 'rolled-back', installedBeforeFailure: installed }), { mode: 0o600 });
      await removeTree(rollback);
      await rm(upgradeLock, { force: true });
    } catch (cause) {
      throw new Error(`${error.message}; AUTOMATIC ROLLBACK FAILED (${cause.message}). Copies kept in ${rollback}; encrypted backup ${resolve(options.output)}; images ${RECOVERY}:*-before-upgrade-${stamp}`);
    }
    throw new Error(`${error.message}. Rolled back: the previous version runs again with its data as before the upgrade.`);
  }
}

async function main() {
  process.umask(0o077);
  const [command, ...args] = process.argv.slice(2);
  const flag = (name) => { const index = args.indexOf(name); return index < 0 ? undefined : args[index + 1]; };
  if (command === 'keygen' && flag('--output')) {
    await writeFile(resolve(flag('--output')), randomBytes(32), { flag: 'wx', mode: 0o600 });
    console.log('Recovery key created. Keep a separate offline copy; losing it makes the backup unrecoverable.'); return;
  }
  if (command === 'backup' && flag('--state') && flag('--output') && flag('--key-file')) {
    const result = await backup({ state: flag('--state'), output: flag('--output'), keyFile: flag('--key-file') });
    console.log(`Encrypted backup complete (${result.files} files); services restarted.`);
    console.log(`Preserve this application image for recovery: ${result.appImage}`); return;
  }
  if (command === 'upgrade' && flag('--state') && flag('--output') && flag('--key-file')) {
    const result = await upgrade({ state: flag('--state'), output: flag('--output'), keyFile: flag('--key-file'), source: flag('--source'), link: flag('--link'), vpsSsh: flag('--vps-ssh'), images: { app: flag('--app-image'), tunnel: flag('--tunnel-image'), tor: flag('--tor-image') }, skipPreflight: args.includes('--skip-preflight'), keep: flag('--keep') ? Number(flag('--keep')) : undefined });
    console.log(`Upgrade complete; encrypted backup kept. Old recovery images removed: ${result.removed.length}. Run doctor.mjs for the Internet checks.`); return;
  }
  if (command === 'verify-backup' && flag('--input') && flag('--key-file')) {
    const result = await verifyBackup({ input: flag('--input'), keyFile: flag('--key-file') });
    console.log(JSON.stringify(result));
    if (!result.ok) process.exitCode = 1; return;
  }
  if (command === 'prune-recovery') {
    console.log(`Removed: ${(await pruneRecovery({ keep: flag('--keep') ? Number(flag('--keep')) : 3, backups: flag('--backups') })).join(', ') || 'nothing'}`); return;
  }
  if (command === 'restore' && flag('--state') && flag('--input') && flag('--key-file')) {
    const result = await restore({ state: flag('--state'), input: flag('--input'), keyFile: flag('--key-file'), port: flag('--port') ? Number(flag('--port')) : undefined, certFile: flag('--tls-cert'), tlsKeyFile: flag('--tls-key'), smtpBind: flag('--smtp-bind'), renewLocalTls: args.includes('--renew-local-tls'), volumeDir: flag('--volume-dir'), rebuildMissing: args.includes('--rebuild-missing-images') });
    console.log(`Restore integrity verified at ${result.origin}; services remain stopped. Start with docker compose -f STATE/compose.json up -d.`); return;
  }
  throw new Error('Usage: maintenance.mjs keygen --output KEY | backup --state STATE --output BACKUP --key-file KEY | upgrade --state STATE --output BACKUP --key-file KEY [--source NEW_SOURCE] [--link STABLE_LINK] [--vps-ssh HOST] [--app-image ID --tunnel-image ID --tor-image ID] [--keep 3] | verify-backup --input BACKUP --key-file KEY | prune-recovery [--keep 3] [--backups DIR] | restore --state NEW_STATE --input BACKUP --key-file KEY [--rebuild-missing-images] [--port PORT] [--smtp-bind SERVER_IPV4] [--volume-dir DIRECTORY]');
}
if (process.argv[1] && import.meta.url === pathToFileURL((await import('node:fs').then((fs) => { try { return fs.realpathSync(process.argv[1]); } catch { return process.argv[1]; } }))).href) main().catch((error) => { console.error(error.message); process.exitCode = 1; });
