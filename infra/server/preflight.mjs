// SPDX-License-Identifier: Apache-2.0
/**
 * Before an upgrade: install the new source on a disposable installation,
 * check it, and apply its migrations to a copy of the real database, then
 * remove everything. Production is only read (a consistent SQLite copy).
 *
 *   node NEW_SOURCE/infra/server/preflight.mjs --state STATE [--work DIR] [--port 28787] [--keep]
 *
 * The disposable installation uses a .test domain, local SMTP only, no Tor
 * and no public port: it can neither send nor receive Internet mail.
 * Its folder (with the database copy) is created next to the state, inside
 * the encrypted vault, and deleted at the end, even on failure.
 */
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, rm, mkdir } from 'node:fs/promises';
import { join, resolve, dirname, basename } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { realpathSync } from 'node:fs';
import { diagnose } from './doctor.mjs';
import { endToEnd } from './e2e-check.mjs';

export const PREFLIGHT_DOMAIN = 'preflight.pgmailcryp.test';
/** Tag holding the tested application image until the upgrade installs it. */
export const PREFLIGHT_IMAGE = 'pgmailcryp-preflight:app';

function run(command, args, { capture = false, cwd } = {}) {
  return new Promise((accept, reject) => {
    const child = spawn(command, args, { cwd, stdio: ['ignore', capture ? 'pipe' : 'inherit', capture ? 'pipe' : 'inherit'] });
    let output = '';
    if (capture) { child.stdout.on('data', (chunk) => { output += chunk; }); child.stderr.on('data', (chunk) => { output += chunk; }); }
    child.once('error', reject);
    child.once('exit', (code) => code === 0 ? accept(output.trim()) : reject(new Error(`${command} ${args[0] ?? ''} failed (${code})${capture ? `: ${output.trim().split('\n').slice(-3).join(' ')}` : ''}`)));
  });
}

/**
 * Consistent copy of a live WAL database without stopping its writer. Uses
 * node:sqlite here when available, otherwise the release's pinned Node image
 * (a host with an older Node, such as Debian's).
 */
export async function snapshotDatabase(from, to) {
  const sqlite = await import('node:sqlite').catch(() => null);
  if (sqlite) {
    const db = new sqlite.DatabaseSync(from, { readOnly: true });
    try { db.exec(`VACUUM INTO '${to.replaceAll("'", "''")}'`); } finally { db.close(); }
    return;
  }
  const versions = JSON.parse(await readFile(new URL('../local/versions.json', import.meta.url), 'utf8'));
  // Read-write mount of the source folder only so SQLite can share the WAL
  // index with the live writer; the connection itself is read-only.
  // Root in the container: the application writes its database as root. The
  // copy is then handed to the calling account.
  await run('docker', ['run', '--rm', '--network', 'none',
    '--mount', `type=bind,source=${dirname(from)},target=/live`, '--mount', `type=bind,source=${dirname(to)},target=/copy`,
    versions.node, 'node', '-e', `const{DatabaseSync}=require('node:sqlite');const d=new DatabaseSync('/live/${basename(from)}',{readOnly:true});d.exec("VACUUM INTO '/copy/${basename(to)}'");d.close();require('node:fs').chownSync('/copy/${basename(to)}',${process.getuid()},${process.getgid()})`], { capture: true });
}

/**
 * The disposable installation holds files its containers wrote as root
 * (database, bridge state): removed by a root container of the pinned Node
 * image when the calling account cannot.
 */
export async function removeAsRoot(path) {
  try { await rm(path, { recursive: true, force: true }); return; } catch (error) { if (error.code !== 'EACCES' && error.code !== 'EPERM') throw error; }
  const versions = JSON.parse(await readFile(new URL('../local/versions.json', import.meta.url), 'utf8'));
  await run('docker', ['run', '--rm', '--network', 'none', '--user', '0', '--entrypoint', 'rm', '--mount', `type=bind,source=${dirname(path)},target=/parent`, versions.node, '-rf', `/parent/${basename(path)}`], { capture: true });
}

/** Security headers every HTML page of the new build must carry. */
export function pageProblems(headers, html = '') {
  const problems = [];
  // An inline script without the page nonce is blocked by the CSP: a broken page.
  for (const tag of html.match(/<script\b[^>]*>/g) ?? []) if (!/\bsrc=/.test(tag) && !/\bnonce=/.test(tag) && !/type="application\/(ld\+)?json"/.test(tag)) problems.push('inline script without nonce');
  const csp = headers.get('content-security-policy') ?? '';
  if (!/script-src[^;]*'self'/.test(csp)) problems.push('no script-src CSP');
  if (/script-src[^;]*'unsafe-eval'/.test(csp) || /script-src[^;]*'unsafe-inline'(?![^;]*'nonce-)/.test(csp)) problems.push('CSP allows eval or inline scripts');
  if (!/object-src 'none'/.test(csp)) problems.push('CSP allows plugins');
  if (headers.get('x-content-type-options') !== 'nosniff') problems.push('no nosniff');
  return problems;
}

export async function preflight({ state, source = fileURLToPath(new URL('../..', import.meta.url)), port = 28787, work, keep = false, reuse = false, skipEndToEnd = false, appImage: prebuilt }) {
  state = resolve(state); source = resolve(source);
  const live = JSON.parse(await readFile(join(state, 'installation.json'), 'utf8'));
  if (port === live.port || port === live.port + 22) throw new Error('Choose a preflight port distinct from the installation');
  const parent = resolve(work ?? dirname(state));
  const root = await mkdtemp(join(parent, '.pgmailcryp-preflight-'));
  const target = join(root, 'state');
  const steps = [];
  const step = (name, detail) => { steps.push({ name, detail }); console.log(`preflight: ${name}${detail ? ` — ${detail}` : ''}`); };
  let project;
  try {
    // 1. A complete fresh installation of the new source.
    await run('node', [join(source, 'infra/local/install.mjs'), '--domain', PREFLIGHT_DOMAIN, '--port', String(port), '--state', target, '--smtp-mode', 'local', '--registration', 'closed', ...(prebuilt ? ['--app-image', prebuilt] : [])]);
    project = JSON.parse(await readFile(join(target, 'installation.json'), 'utf8')).project;
    if (project === live.project) throw new Error('Preflight would reuse the live project name');
    step('installed', `${project} on 127.0.0.1:${port}`);
    const report = await diagnose({ state: target, mount: root, offline: true, skipVault: true });
    const broken = report.results.filter((item) => item.status === 'fail' && /^(service-|app-health|ports)/.test(item.id));
    if (!report.results.some((item) => item.id === 'app-health' && item.status === 'ok')) broken.push({ id: 'app-health', detail: 'not confirmed ready' });
    if (broken.length) throw new Error(broken.map((item) => `${item.id}: ${item.detail}`).join('; '));
    step('services and health', `${report.results.filter((item) => item.id.startsWith('service-')).length} services running`);
    const page = await fetch(`http://127.0.0.1:${port}/login`, { redirect: 'manual', signal: AbortSignal.timeout(15_000) });
    if (page.status >= 500) throw new Error(`login page answered ${page.status}`);
    const problems = [...new Set(pageProblems(page.headers, await page.text()))];
    if (problems.length) throw new Error(`login page: ${problems.join(', ')}`);
    const manifest = await fetch(`http://127.0.0.1:${port}/pgmailcryp-client.json`, { signal: AbortSignal.timeout(15_000) });
    const digest = manifest.ok ? (await manifest.json()).digest : null;
    if (!digest) throw new Error('client code manifest missing');
    step('web page and client fingerprint', digest);
    await run('docker', ['compose', '-f', join(target, 'compose.json'), 'exec', '-T', 'app', 'node', 'infra/local/seed-test.mjs'], { capture: true });
    step('test accounts created');
    // Real OpenPGP mail through Stalwart and the bridge, across an outage and
    // a crash, decrypted with the recipient's key. Takes a few minutes.
    if (!skipEndToEnd) {
      const e2e = await endToEnd({ state: target, run, log: (line) => console.log(`preflight: ${line}`) });
      step('outage, recovery and decryption', `${e2e.seconds} s after restart`);
    }

    // 2. The new migrations on a copy of the real database, without network.
    const copy = join(root, 'migration');
    await mkdir(copy, { mode: 0o700 });
    await snapshotDatabase(join(state, 'native', 'mail.sqlite'), join(copy, 'mail.sqlite'));
    const script = "import('/app/apps/server/src/sqlite.mjs').then(({SqliteDatabase,migrate})=>{const d=new SqliteDatabase('/work/mail.sqlite');migrate(d,'/app/drizzle');const n=d.sqlite.prepare('SELECT count(*) n FROM pgmailcryp_migrations').get().n;if(d.sqlite.prepare('PRAGMA foreign_key_check').all().length)throw new Error('foreign keys');d.close();console.log('migrations '+n)})";
    const output = await run('docker', ['run', '--rm', '--network', 'none', '--mount', `type=bind,source=${copy},target=/work`, `${project}:local`, 'node', '-e', script], { capture: true });
    step('migrations on a copy of the live database', output.split('\n').pop());
    // The upgrade reuses this tested image instead of building it a second time.
    const appImage = (await run('docker', ['image', 'inspect', '-f', '{{.Id}}', `${project}:local`], { capture: true })).trim();
    if (reuse) await run('docker', ['tag', appImage, PREFLIGHT_IMAGE], { capture: true });
    return { ok: true, steps, digest, appImage };
  } finally {
    if (!keep) {
      if (project) {
        await run('docker', ['compose', '-f', join(target, 'compose.json'), 'down', '-v', '--remove-orphans'], { capture: true }).catch(() => {});
        // Its own image only (pinned images are shared with the installation).
        await run('docker', ['image', 'rm', `${project}:local`], { capture: true }).catch(() => {});
      }
      await removeAsRoot(root);
      step('disposable installation removed');
    } else console.log(`preflight: kept in ${root}`);
  }
}

const main = (() => { try { return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href; } catch { return false; } })();
if (main) {
  const args = process.argv.slice(2);
  const flag = (name) => { const index = args.indexOf(name); return index < 0 ? undefined : args[index + 1]; };
  if (!flag('--state')) { console.error('Usage: node NEW_SOURCE/infra/server/preflight.mjs --state STATE [--port 28787] [--work DIR] [--keep] [--skip-e2e]'); process.exit(2); }
  preflight({ state: flag('--state'), port: flag('--port') ? Number(flag('--port')) : undefined, work: flag('--work'), keep: args.includes('--keep'), skipEndToEnd: args.includes('--skip-e2e') })
    .then((result) => console.log(`preflight passed (client ${result.digest})`))
    .catch((error) => { console.error(`preflight FAILED: ${error.message}`); process.exitCode = 1; });
}
