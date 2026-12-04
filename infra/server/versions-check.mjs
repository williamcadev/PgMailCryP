// SPDX-License-Identifier: Apache-2.0
/**
 * Are Stalwart, Node and Tor behind their upstream releases?
 *
 *   node infra/server/versions-check.mjs [--state STATE] [--json]
 *
 * Reads only public release lists (GitHub releases of Stalwart, the nodejs.org
 * release index, the Debian archive for the tor package); it sends no
 * information about this installation. The result is cached for `doctor` and
 * the monitor (~/.local/state/pgmailcryp/versions-check.json); it changes
 * nothing. Updating is a source change (versions.json, tor.Dockerfile)
 * followed by `maintenance.mjs upgrade`, which first runs the preflight.
 */
import { execFile } from 'node:child_process';
import { readFile, writeFile, mkdir, rename } from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { realpathSync } from 'node:fs';
import { defaultCacheDir } from './doctor.mjs';

const exec = (command, args) => new Promise((accept) => execFile(command, args, { timeout: 60_000 }, (error, stdout) => accept(error ? null : String(stdout).trim())));

/** Numeric comparison of dotted versions, ignoring a leading v and suffixes. */
export function compareVersions(a, b) {
  const parts = (value) => String(value).replace(/^v/, '').split(/[.+~-]/).map((part) => Number.parseInt(part, 10)).map((n) => (Number.isFinite(n) ? n : 0));
  const x = parts(a), y = parts(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) - (y[i] ?? 0);
  return 0;
}

export function pinnedStalwart(versions) {
  return /:(v?\d+\.\d+\.\d+)/.exec(versions.stalwart)?.[1] ?? null;
}

/** Latest Node release of the same major; security when any newer release says so. */
export function nodeUpdate(index, current) {
  const major = String(current).replace(/^v/, '').split('.')[0];
  const line = index.filter((item) => item.version.startsWith(`v${major}.`)).sort((a, b) => compareVersions(b.version, a.version));
  if (!line.length) return null;
  const newer = line.filter((item) => compareVersions(item.version, current) > 0);
  return { component: 'node', current, latest: line[0].version, security: newer.some((item) => item.security === true), behind: newer.length > 0 };
}

/**
 * Debian madison JSON, already limited to the release's suites by the query:
 * [{ tor: { oldstable: { "0.4.9.11-0+deb12u1": {...} }, ... } }]. Suites are
 * named by alias (stable, oldstable…); backports and debug suites are ignored.
 */
export function debianLatest(madison) {
  const versions = [];
  for (const entry of Array.isArray(madison) ? madison : [madison]) for (const bySuite of Object.values(entry ?? {})) for (const [suite, byVersion] of Object.entries(bySuite ?? {})) {
    if (/debug|backports/.test(suite)) continue;
    versions.push(...Object.keys(byVersion ?? {}));
  }
  return versions.sort((a, b) => compareVersions(b, a))[0] ?? null;
}

export async function checkVersions({ fetcher = fetch, versions, tor, node, torImage } = {}) {
  versions ??= JSON.parse(await readFile(new URL('../local/versions.json', import.meta.url), 'utf8'));
  const get = async (url) => { const response = await fetcher(url, { headers: { accept: 'application/json', 'user-agent': 'pgmailcryp-versions-check' }, signal: AbortSignal.timeout(20_000) }); if (!response.ok) throw new Error(`${new URL(url).host} answered ${response.status}`); return response.json(); };
  const components = [], errors = [];
  try {
    const release = await get('https://api.github.com/repos/stalwartlabs/stalwart/releases/latest');
    const current = pinnedStalwart(versions);
    components.push({ component: 'stalwart', current, latest: release.tag_name, behind: !!current && compareVersions(release.tag_name, current) > 0, security: /security|CVE-\d{4}-\d+/i.test(`${release.name ?? ''}\n${release.body ?? ''}`) });
  } catch (error) { errors.push(`stalwart: ${error.message}`); }
  try {
    node ??= await exec('docker', ['run', '--rm', '--network', 'none', versions.node, 'node', '--version']);
    if (!node) throw new Error('cannot read the pinned Node version (docker)');
    const update = nodeUpdate(await get('https://nodejs.org/dist/index.json'), node);
    if (update) components.push(update);
  } catch (error) { errors.push(`node: ${error.message}`); }
  if (tor !== undefined || torImage) try {
    tor ??= await exec('docker', ['run', '--rm', '--network', 'none', '--entrypoint', 'dpkg-query', torImage, '-W', '-f=${Version}', 'tor']);
    const latest = debianLatest(await get('https://api.ftp-master.debian.org/madison?package=tor&f=json&s=bookworm,bookworm-security,bookworm-updates'));
    if (!latest) throw new Error('no Debian tor version found');
    // Debian fixes Tor security issues in the security suite: being behind it is a security update.
    components.push({ component: 'tor', current: tor ?? 'unknown', latest, behind: !tor || compareVersions(latest, tor) > 0, security: !!tor && compareVersions(latest, tor) > 0 });
  } catch (error) { errors.push(`tor: ${error.message}`); }
  return { version: 1, at: new Date().toISOString(), components, updates: components.filter((item) => item.behind), errors };
}

const main = (() => { try { return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href; } catch { return false; } })();
if (main) {
  const args = process.argv.slice(2);
  const flag = (name) => { const index = args.indexOf(name); return index < 0 ? undefined : args[index + 1]; };
  let torImage;
  if (flag('--state')) {
    const installation = JSON.parse(await readFile(join(flag('--state'), 'installation.json'), 'utf8'));
    if (installation.webAccess?.mode === 'tor-only') torImage = `${installation.project}:tor`;
  }
  const result = await checkVersions({ torImage });
  const dir = defaultCacheDir();
  await mkdir(dir, { recursive: true, mode: 0o700 });
  await writeFile(join(dir, 'versions-check.json.next'), JSON.stringify(result), { mode: 0o600 });
  await rename(join(dir, 'versions-check.json.next'), join(dir, 'versions-check.json'));
  if (args.includes('--json')) console.log(JSON.stringify(result, null, 2));
  else {
    for (const item of result.components) console.log(`${item.behind ? (item.security ? 'SECURITY' : 'UPDATE  ') : 'OK      '} ${item.component.padEnd(9)} ${item.current} ${item.behind ? `→ ${item.latest}` : ''}`);
    for (const error of result.errors) console.log(`ERROR    ${error}`);
  }
  process.exitCode = result.errors.length ? 1 : result.updates.length ? 2 : 0;
}
