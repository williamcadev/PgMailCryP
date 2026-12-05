// SPDX-License-Identifier: Apache-2.0
/**
 * One command that says whether an installation is healthy, and why not.
 *
 *   node infra/server/doctor.mjs [--mount /srv/pgmailcryp] [--state STATE] [--json] [--offline]
 *   node infra/server/doctor.mjs alert [--mount ...]   # what the monitor timer runs
 *
 * Checks: encrypted vault, services, application health, DNS (MX, A, PTR,
 * SPF, DMARC, DKIM), certificates, the public SMTP listener behind the tunnel,
 * Tor (onion service and its authorized clients), backups, off-site copy,
 * restore test, disk space, exposed ports, timers, key directory and
 * component versions. It reads; it never changes the installation.
 * Exit code: 0 healthy, 1 a failure, 2 only warnings.
 */
import { execFile } from 'node:child_process';
import { Resolver } from 'node:dns/promises';
import { connect } from 'node:net';
import { X509Certificate } from 'node:crypto';
import { readFile, readdir, stat, statfs, mkdir, writeFile, rename, access } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { homedir } from 'node:os';
import { pathToFileURL } from 'node:url';
import { realpathSync } from 'node:fs';
import { imageDrift } from './image-drift.mjs';

export const LIMITS = { certWarnDays: 21, certFailDays: 7, backupWarnHours: 30, backupFailHours: 50, restoreTestDays: 9, diskWarnPercent: 85, diskFailPercent: 95, versionCheckDays: 8 };
const ok = (id, detail) => ({ id, status: 'ok', detail });
const warn = (id, detail) => ({ id, status: 'warn', detail });
const fail = (id, detail) => ({ id, status: 'fail', detail });
const skip = (id, detail) => ({ id, status: 'skip', detail });

export function run(command, args, { timeout = 20_000 } = {}) {
  return new Promise((accept) => execFile(command, args, { timeout, maxBuffer: 4 << 20 }, (error, stdout, stderr) => accept({ code: error ? (typeof error.code === 'number' ? error.code : 1) : 0, stdout: String(stdout), stderr: String(stderr) })));
}
const exists = (path) => access(path).then(() => true, () => false);
const readJson = async (path) => JSON.parse(await readFile(path, 'utf8'));
const hoursSince = (ms, now) => (now - ms) / 3_600_000;

/** Days left on a PEM certificate, and whether it covers `host`. */
export function certificateState(pem, host, now = Date.now()) {
  const cert = new X509Certificate(pem);
  return { days: Math.floor((Date.parse(cert.validTo) - now) / 86_400_000), covers: host ? cert.checkHost(host) !== undefined : true };
}

export function certificateCheck(id, pem, host, now = Date.now()) {
  const { days, covers } = certificateState(pem, host, now);
  if (!covers) return fail(id, `does not cover ${host}`);
  if (days < LIMITS.certFailDays) return fail(id, `expires in ${days} days`);
  if (days < LIMITS.certWarnDays) return warn(id, `expires in ${days} days: renewal did not happen`);
  return ok(id, `valid ${days} more days`);
}

export function backupCheck(files, now = Date.now()) {
  const auto = files.filter((file) => /^auto-\d{8}-\d{6}\.pgm$/.test(file.name)).sort((a, b) => b.mtimeMs - a.mtimeMs);
  if (!auto.length) return fail('backup', 'no automatic backup');
  const age = hoursSince(auto[0].mtimeMs, now);
  if (auto[0].size < 1024) return fail('backup', `latest backup ${auto[0].name} is nearly empty`);
  if (age > LIMITS.backupFailHours) return fail('backup', `latest backup ${Math.round(age)} h old: backups stopped`);
  if (age > LIMITS.backupWarnHours) return warn('backup', `latest backup ${Math.round(age)} h old`);
  return ok('backup', `${auto[0].name}, ${Math.round(age)} h old, ${auto.length} kept`);
}

export function diskCheck(id, { blocks, bavail, bsize }) {
  const used = blocks ? Math.round(100 * (1 - bavail / blocks)) : 0;
  const free = `${Math.round((bavail * bsize) / 1e9)} GB free`;
  if (used >= LIMITS.diskFailPercent) return fail(id, `${used} % used, ${free}`);
  if (used >= LIMITS.diskWarnPercent) return warn(id, `${used} % used, ${free}`);
  return ok(id, `${used} % used, ${free}`);
}

/** Ports the compose file publishes; anything but loopback, SMTP and WKD is a leak. */
export function exposedPorts(compose, installation) {
  const allowed = new Set(['25', ...(installation.wkd?.enabled ? ['443'] : [])]);
  const problems = [];
  for (const [name, service] of Object.entries(compose.services ?? {})) for (const port of service.ports ?? []) {
    const parts = String(port).split(':');
    const host = parts.length === 3 ? parts[0] : '0.0.0.0', published = parts.length === 3 ? parts[1] : parts[0];
    if (host === '127.0.0.1') continue;
    if (!allowed.has(published)) problems.push(`${name} publishes ${port}`);
  }
  if (installation.webAccess?.mode === 'tor-only') for (const service of Object.values(compose.services ?? {})) for (const port of service.ports ?? []) if (/:(8787|8443)$/.test(String(port)) && !String(port).startsWith('127.0.0.1:')) problems.push(`web port ${port} published in Tor mode`);
  return problems;
}

/** Read the first SMTP line (220 banner) from host:25. */
export function smtpBanner(host, { port = 25, timeout = 10_000 } = {}) {
  return new Promise((accept) => {
    const socket = connect({ host, port, timeout });
    let data = '';
    const done = (value) => { socket.destroy(); accept(value); };
    socket.on('data', (chunk) => { data += chunk; if (data.includes('\n')) done({ ok: /^220[ -]/.test(data), banner: data.split(/\r?\n/)[0].slice(0, 120) }); });
    socket.on('timeout', () => done({ ok: false, error: 'timeout' }));
    socket.on('error', (error) => done({ ok: false, error: error.code ?? error.message }));
  });
}

async function locate(options) {
  const mount = resolve(options.mount ?? process.env.PGMAILCRYP_VAULT_MOUNT ?? '/srv/pgmailcryp');
  const state = resolve(options.state ?? join(mount, 'state'));
  return { mount, state, keys: join(mount, 'keys'), backups: join(mount, 'backups'), vaultFile: process.env.PGMAILCRYP_VAULT_FILE ?? '/srv/pgmailcryp.vault' };
}

export async function diagnose(options = {}) {
  const now = Date.now();
  const where = await locate(options);
  const results = [];
  const add = (item) => { results.push(item); return item; };
  const vaulted = !options.skipVault && await exists(where.vaultFile);
  if (vaulted) {
    const mounted = (await run('mountpoint', ['-q', where.mount])).code === 0;
    add(mounted ? ok('vault', `${where.mount} open`) : fail('vault', `${where.mount} closed: unlock it (sudo infra/server/vault.sh unlock); mail is not received meanwhile`));
    if (!mounted) { add(diskCheck('disk-system', await statfs('/'))); return finish(results); }
  }
  let installation, compose;
  try { installation = await readJson(join(where.state, 'installation.json')); compose = await readJson(join(where.state, 'compose.json')); }
  catch { add(fail('installation', `no readable installation in ${where.state}`)); return finish(results); }
  const upgrading = await readJson(join(where.state, '..', '.upgrade-in-progress')).catch(() => null);
  if (upgrading) add(hoursSince(Date.parse(upgrading.started), now) > 2 ? fail('upgrade', `an upgrade started ${upgrading.started} never finished; rollback copies in ${upgrading.rollback}`) : warn('upgrade', 'upgrade in progress'));
  add(ok('installation', `${installation.domain}, ${installation.webAccess?.mode ?? 'local'} web access, SMTP ${installation.smtpTransport?.mode ?? 'local'}`));

  // Services and application health.
  const ps = await run('docker', ['compose', '-f', join(where.state, 'compose.json'), 'ps', '--all', '--format', 'json']);
  const services = ps.code === 0 ? ps.stdout.split('\n').filter(Boolean).map((line) => JSON.parse(line)) : [];
  for (const name of Object.keys(compose.services ?? {})) {
    const item = services.find((service) => service.Service === name);
    if (!item || item.State !== 'running') add(fail(`service-${name}`, item ? `${item.State} (${item.Status})` : 'not created'));
    else if (/unhealthy/.test(item.Status ?? '')) add(fail(`service-${name}`, item.Status));
    else add(ok(`service-${name}`, item.Status));
  }
  const health = await run('docker', ['compose', '-f', join(where.state, 'compose.json'), 'exec', '-T', 'app', 'node', '-e', "fetch('http://127.0.0.1:8787/healthz',{signal:AbortSignal.timeout(4000)}).then(async r=>{const b=await r.json();if(!r.ok||b.status!=='ready')process.exitCode=1}).catch(()=>{process.exitCode=1})"]);
  add(health.code === 0 ? ok('app-health', 'ready') : fail('app-health', 'the application does not answer ready'));
  // RFC 9580 algorithms (or v6 keys): most mail software cannot encrypt to them yet.
  const keyScript = "const o=require(require('node:module').createRequire('/app/apps/web/package.json').resolve('openpgp'));const d=new (require('node:sqlite').DatabaseSync)('/runtime/native/mail.sqlite',{readOnly:true});const m=new Set(['ed25519','x25519','ed448','x448']);(async()=>{let n=0;for(const r of d.prepare('SELECT public_key_armored a FROM mailbox_pgp_key WHERE revoked_at IS NULL').all()){const k=await o.readKey({armoredKey:r.a});if(k.keyPacket.version===6||[k,...k.getSubkeys()].some(p=>m.has(String(p.getAlgorithmInfo().algorithm))))n++}console.log(n)})().catch(()=>process.exit(1))";
  const keys = await run('docker', ['compose', '-f', join(where.state, 'compose.json'), 'exec', '-T', 'app', 'node', '-e', keyScript]);
  const modern = keys.code === 0 ? Number(keys.stdout.trim()) : NaN;
  if (modern > 0) add(warn('keys', `${modern} mailbox key(s) use RFC 9580 algorithms most mail software cannot use yet: their owners should use Sécurité → Remplacer ma clé`));
  else if (modern === 0) add(ok('keys', 'every mailbox key is readable by GnuPG 2.4 and Thunderbird'));
  const drift = await imageDrift(where.state).catch(() => []);
  add(drift.length ? warn('images', `${drift.map((item) => `${item.service} runs ${item.running}, tag is ${item.tagged}`).join('; ')}: rerun the installer or docker compose up -d --force-recreate`) : ok('images', 'every container runs its tagged image'));

  // Exposure.
  const leaks = exposedPorts(compose, installation);
  add(leaks.length ? fail('ports', leaks.join('; ')) : ok('ports', 'only loopback, SMTP' + (installation.wkd?.enabled ? ' and the key directory' : '') + ' are published'));

  // SMTP profile, DNS and certificates.
  const receive = await readJson(join(where.state, 'smtp-receive', 'config.json')).catch(() => null);
  const profile = receive?.profile;
  if (profile && !options.offline) {
    const resolver = new Resolver({ timeout: 4000, tries: 2 });
    resolver.setServers(['1.1.1.1', '9.9.9.9']);
    const domain = profile.domain, host = profile.smtpHostname, ip = profile.publicIPv4;
    const mx = await resolver.resolveMx(domain).catch(() => []);
    add(mx.some((item) => item.exchange.toLowerCase() === host) ? ok('dns-mx', `${domain} → ${host}`) : fail('dns-mx', `MX of ${domain} is not ${host} (${mx.map((item) => item.exchange).join(', ') || 'none'})`));
    const a = await resolver.resolve4(host).catch(() => []);
    add(a.includes(ip) ? ok('dns-a', `${host} → ${ip}`) : fail('dns-a', `${host} → ${a.join(', ') || 'none'}, expected ${ip}`));
    const ptr = await resolver.reverse(ip).catch(() => []);
    add(ptr.map((name) => name.toLowerCase()).includes(host) ? ok('dns-ptr', `${ip} → ${host}`) : warn('dns-ptr', `PTR of ${ip} is ${ptr.join(', ') || 'missing'}, expected ${host}: big providers may refuse mail`));
    const txt = async (name) => (await resolver.resolveTxt(name).catch(() => [])).map((parts) => parts.join(''));
    const spf = (await txt(domain)).find((value) => value.startsWith('v=spf1'));
    add(spf?.includes(`ip4:${ip}`) || spf?.includes(' mx') ? ok('dns-spf', spf) : fail('dns-spf', spf ? `SPF does not authorize ${ip}: ${spf}` : 'no SPF record'));
    const dmarc = (await txt(`_dmarc.${domain}`)).find((value) => value.startsWith('v=DMARC1'));
    add(dmarc ? ok('dns-dmarc', dmarc) : warn('dns-dmarc', 'no DMARC record'));
    if (profile.dkimSelector) {
      const dkim = (await txt(`${profile.dkimSelector}._domainkey.${domain}`)).find((value) => value.includes('p='));
      add(dkim ? ok('dns-dkim', `${profile.dkimSelector} published`) : fail('dns-dkim', `no DKIM key at ${profile.dkimSelector}._domainkey.${domain}`));
    }
    // Public SMTP listener, from inside the installation's namespace at the
    // address the Internet reaches (the tunnel address in VPS mode). An
    // outside view is impossible from here when the ISP blocks port 25.
    const listen = installation.smtpTunnel?.originAddress ?? '127.0.0.1';
    const probe = await run('docker', ['compose', '-f', join(where.state, 'compose.json'), 'exec', '-T', 'app', 'node', '-e', `const s=require('node:net').connect({host:${JSON.stringify(listen)},port:25,timeout:8000});let d='';s.on('data',c=>{d+=c;if(d.includes('\\n')){console.log(d.split(/\\r?\\n/)[0].slice(0,120));s.destroy()}});s.on('timeout',()=>{console.log('timeout');s.destroy()});s.on('error',e=>console.log(e.code||e.message))`]);
    const greeting = probe.stdout.trim();
    add(/^220[ -]/.test(greeting) ? ok('smtp-listener', `${listen}:25 ${greeting}`) : fail('smtp-listener', `${listen}:25 does not greet (${greeting || 'no answer'})`));
    if (installation.wkd?.enabled) {
      const { checkWkd } = await import('./wkd.mjs');
      const result = await checkWkd(installation.domain);
      add(result.ok ? ok('wkd', `https://${result.host} serves the key directory`) : fail('wkd', `https://${result.host}: ${result.error ?? result.status} (DNS A record, port 443, VPS bundle with wkd?)`));
      if (installation.wkd.mtaSts) {
        const { checkMtaSts } = await import('./wkd.mjs');
        const sts = await checkMtaSts(installation.domain);
        const record = (await txt(`_mta-sts.${installation.domain}`)).find((value) => value.startsWith('v=STSv1'));
        const expected = installation.wkd.mtaSts;
        add(!sts.ok ? fail('mta-sts', `https://${sts.host}: ${sts.error ?? sts.status ?? 'no policy'}`)
          : sts.mode !== expected.mode ? warn('mta-sts', `policy says ${sts.mode}, installation says ${expected.mode}`)
          : !record?.includes(`id=${expected.id}`) ? warn('mta-sts', `_mta-sts TXT is ${record ?? 'missing'}; expected id=${expected.id}`)
          : ok('mta-sts', `${expected.mode}, id ${expected.id}`));
      }
    }
  } else if (!profile) add(skip('dns', 'no Internet SMTP profile'));
  if (receive?.certificate) {
    const folder = join(where.state, 'smtp-receive', receive.certificate);
    const pem = await readFile(join(folder, 'server.crt'), 'utf8').catch(() => readFile(join(folder, 'fullchain.pem'), 'utf8')).catch(() => null);
    add(pem ? certificateCheck('cert-smtp', pem, profile?.smtpHostname, now) : fail('cert-smtp', 'SMTP certificate file missing'));
    // What an Internet client meets behind the tunnel: STARTTLS with this
    // certificate, no plaintext sender, no AUTH, relaying refused with 5xx.
    if (pem && profile?.smtpHostname && installation.smtpTunnel?.originAddress) {
      const check = await run('docker', ['compose', '-f', join(where.state, 'compose.json'), 'exec', '-T', 'app', 'node', 'infra/server/smtp-receive-check.mjs', 'check-receipt', installation.smtpTunnel.originAddress, '25', profile.smtpHostname, new X509Certificate(pem).fingerprint256]);
      add(check.code === 0 ? ok('smtp-relay', 'STARTTLS with the installed certificate, no plaintext sender, no AUTH, relaying refused') : fail('smtp-relay', (check.stderr || check.stdout).trim().split('\n').pop().slice(0, 200) || 'receipt check failed'));
    }
  }
  if (installation.wkd?.enabled) {
    const pem = await readFile(join(where.state, 'wkd-tls', 'fullchain.pem'), 'utf8').catch(() => null);
    add(pem ? certificateCheck('cert-wkd', pem, installation.wkd.host, now) : fail('cert-wkd', 'key directory certificate missing'));
  }
  if (installation.tls?.mode === 'provided') {
    const pem = await readFile(join(where.state, 'tls', 'fullchain.pem'), 'utf8').catch(() => null);
    if (pem) add(certificateCheck('cert-web', pem, new URL(installation.origin).hostname, now));
  }

  // Tor: the onion service exists and never without authorized clients.
  if (installation.webAccess?.mode === 'tor-only') {
    const clients = await readdir(join(where.state, 'tor', 'service', 'authorized_clients')).then((names) => names.filter((name) => name.endsWith('.auth')), () => []);
    const hostname = await readFile(join(where.state, 'tor', 'service', 'hostname'), 'utf8').catch(() => '');
    if (!clients.length) add(fail('tor', 'no authorized client: the onion service must not run'));
    else if (!/^[a-z2-7]{56}\.onion$/.test(hostname.trim())) add(fail('tor', 'onion hostname missing'));
    else {
      const logs = await run('docker', ['compose', '-f', join(where.state, 'compose.json'), 'logs', '--since', '6h', '--no-log-prefix', 'tor']);
      const bootstrapped = /Bootstrapped 100%/.test(logs.stdout + logs.stderr);
      add(bootstrapped || services.find((s) => s.Service === 'tor')?.State === 'running' ? ok('tor', `${clients.length} authorized client(s)`) : fail('tor', 'Tor is not connected'));
    }
  }

  // Backups, off-site copy, restore test.
  const backupFiles = await readdir(where.backups).then((names) => Promise.all(names.map(async (name) => ({ name, ...(await stat(join(where.backups, name))) }))), () => []);
  add(backupCheck(backupFiles, now));
  const offsite = await exists(join(where.keys, 'offsite-target'));
  const offsiteState = await readJson(join(where.backups, '.last-offsite.json')).catch(() => null);
  if (!offsite) add(warn('offsite', 'no off-site copy: a disk failure or theft loses everything (routine.sh offsite-setup)'));
  else if (!offsiteState || hoursSince(Date.parse(offsiteState.at), now) > LIMITS.backupFailHours) add(fail('offsite', offsiteState ? `last off-site copy ${Math.round(hoursSince(Date.parse(offsiteState.at), now))} h ago` : 'no off-site copy recorded yet'));
  else add(ok('offsite', `sent ${Math.round(hoursSince(Date.parse(offsiteState.at), now))} h ago`));
  const restore = await readJson(join(where.backups, '.last-restore-test.json')).catch(() => null);
  if (!restore) add(warn('restore-test', 'never tested (maintenance.mjs verify-backup)'));
  else if (!restore.ok) add(fail('restore-test', `last restore test failed: ${restore.error ?? 'unknown'}`));
  else if (hoursSince(Date.parse(restore.at), now) > LIMITS.restoreTestDays * 24) add(warn('restore-test', `last restore test ${Math.round(hoursSince(Date.parse(restore.at), now) / 24)} days ago`));
  else add(ok('restore-test', `${restore.backup} opened and verified ${Math.round(hoursSince(Date.parse(restore.at), now))} h ago`));

  // Disk space.
  add(diskCheck('disk-system', await statfs('/')));
  if (vaulted) add(diskCheck('disk-vault', await statfs(where.mount)));

  // Timers.
  for (const unit of ['pgmailcryp-routine', 'pgmailcryp-monitor']) {
    const active = await run('systemctl', ['is-active', `${unit}.timer`]);
    const failed = await run('systemctl', ['is-failed', `${unit}.service`]);
    if (active.stdout.trim() !== 'active') add(warn(`timer-${unit}`, `${unit}.timer is ${active.stdout.trim() || 'absent'}`));
    else if (failed.stdout.trim() === 'failed') add(fail(`timer-${unit}`, `last ${unit} run failed: journalctl -u ${unit}.service`));
    else add(ok(`timer-${unit}`, 'active'));
  }

  // Versions: running images against the release pins, and the upstream check.
  const versions = await readJson(new URL('../local/versions.json', import.meta.url)).catch(() => null);
  const stalwart = services.find((service) => service.Service === 'stalwart');
  if (versions && stalwart && !String(versions.stalwart).startsWith(String(stalwart.Image).split('@')[0])) add(warn('version-stalwart', `running ${stalwart.Image}, release pins ${versions.stalwart}`));
  const upstream = await readJson(join(options.cacheDir ?? defaultCacheDir(), 'versions-check.json')).catch(() => null);
  if (!upstream) add(warn('updates', 'never checked (node infra/server/versions-check.mjs)'));
  else if (hoursSince(Date.parse(upstream.at), now) > LIMITS.versionCheckDays * 24) add(warn('updates', `last checked ${upstream.at}`));
  else if (upstream.updates?.length) add(warn('updates', upstream.updates.map((item) => `${item.component} ${item.current} → ${item.latest}${item.security ? ' (security)' : ''}`).join('; ')));
  else add(ok('updates', `Stalwart, Node and Tor up to date (${upstream.at.slice(0, 10)})`));
  return finish(results);
}

function finish(results) {
  const status = results.some((item) => item.status === 'fail') ? 'fail' : results.some((item) => item.status === 'warn') ? 'warn' : 'ok';
  return { status, at: new Date().toISOString(), results };
}

export const defaultCacheDir = () => process.env.PGMAILCRYP_MONITOR_DIR ?? join(homedir(), '.local', 'state', 'pgmailcryp');

/**
 * Notify on change only: a new failure, a failure that cleared, or a
 * reminder every 24 h while something stays broken. Messages carry check
 * names and short reasons, never mail content, addresses or secrets.
 */
export function alertsToSend(previous, report, now = Date.now()) {
  const before = new Map((previous?.results ?? []).map((item) => [item.id, item.status]));
  const bad = report.results.filter((item) => item.status === 'fail' || item.status === 'warn');
  const fresh = bad.filter((item) => before.get(item.id) !== item.status);
  const cleared = [...before].filter(([id, status]) => (status === 'fail' || status === 'warn') && !bad.some((item) => item.id === id)).map(([id]) => id);
  const remind = bad.length && previous?.notifiedAt && now - Date.parse(previous.notifiedAt) > 24 * 3_600_000;
  if (!fresh.length && !cleared.length && !remind) return null;
  const lines = [...(remind && !fresh.length ? bad : fresh).map((item) => `${item.status === 'fail' ? 'ÉCHEC' : 'attention'} ${item.id} : ${item.detail}`), ...cleared.map((id) => `rétabli ${id}`)];
  return { priority: bad.some((item) => item.status === 'fail') ? 'high' : 'default', title: bad.length ? `PgMailCryP : ${bad.filter((item) => item.status === 'fail').length} échec(s), ${bad.filter((item) => item.status === 'warn').length} avertissement(s)` : 'PgMailCryP : tout est rétabli', body: lines.join('\n').slice(0, 3500) };
}

/** POST in the ntfy format (also understood by many webhook relays). */
export async function notify(config, message, fetcher = fetch) {
  const headers = { 'content-type': 'text/plain; charset=utf-8', title: encodeURIComponent(message.title), priority: message.priority, tags: message.priority === 'high' ? 'warning' : 'information_source' };
  if (config.token) headers.authorization = `Bearer ${config.token}`;
  const response = await fetcher(config.url, { method: 'POST', headers, body: message.body, signal: AbortSignal.timeout(15_000) });
  if (!response.ok) throw new Error(`alert endpoint answered ${response.status}`);
}

export async function alert(options = {}) {
  const configPath = options.config ?? '/etc/pgmailcryp/alert.json';
  const config = await readJson(configPath).catch(() => null);
  if (!config?.url || !/^https:\/\//.test(config.url)) throw new Error(`Configure ${configPath} with {"url":"https://ntfy.sh/<secret-topic>"} (routine.sh alert-setup)`);
  const dir = options.cacheDir ?? defaultCacheDir();
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const statePath = join(dir, 'monitor.json');
  const previous = await readJson(statePath).catch(() => null);
  // Network-wide checks every hour; local ones every run.
  const report = await diagnose({ ...options, offline: previous?.onlineAt && Date.now() - Date.parse(previous.onlineAt) < 3_600_000 });
  if (report.results.some((item) => item.id === 'dns-mx')) report.onlineAt = report.at; else if (previous?.onlineAt) {
    report.onlineAt = previous.onlineAt;
    // Keep the last online results so they neither clear nor re-alert.
    for (const item of previous.results ?? []) if (/^(dns-|wkd$)/.test(item.id) && !report.results.some((r) => r.id === item.id)) report.results.push(item);
  }
  const message = alertsToSend(previous, report);
  report.notifiedAt = previous?.notifiedAt;
  if (message) { await notify(config, message); report.notifiedAt = new Date().toISOString(); }
  // Dead man's switch: an external service raises the alarm when this stops (Lenovo off, timer broken).
  if (config.heartbeatUrl) await fetch(config.heartbeatUrl, { method: 'GET', signal: AbortSignal.timeout(15_000) }).catch(() => {});
  await writeFile(`${statePath}.next`, JSON.stringify(report), { mode: 0o600 });
  await rename(`${statePath}.next`, statePath);
  return { report, message };
}

function print(report) {
  const mark = { ok: 'OK  ', warn: 'WARN', fail: 'FAIL', skip: 'SKIP' };
  for (const item of report.results) console.log(`${mark[item.status]} ${item.id.padEnd(22)} ${item.detail ?? ''}`);
  console.log(`\n${report.status === 'ok' ? 'Healthy.' : report.status === 'warn' ? 'Working, with warnings.' : 'Something is broken.'}`);
}

const main = (() => { try { return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href; } catch { return false; } })();
if (main) {
  const args = process.argv.slice(2);
  const flag = (name) => { const index = args.indexOf(name); return index < 0 ? undefined : args[index + 1]; };
  const options = { mount: flag('--mount'), state: flag('--state'), offline: args.includes('--offline'), config: flag('--config') };
  try {
    if (args[0] === 'alert') {
      const { report, message } = await alert(options);
      console.log(`${report.status}${message ? ': alert sent' : ''}`);
    } else if (args[0] === 'alert-test') {
      const config = await readJson(options.config ?? '/etc/pgmailcryp/alert.json');
      await notify(config, { title: 'PgMailCryP : test d’alerte', priority: 'default', body: 'Les alertes de ce serveur arrivent bien ici.' });
      console.log('test alert sent');
    } else {
      const report = await diagnose(options);
      if (args.includes('--json')) console.log(JSON.stringify(report, null, 2)); else print(report);
      process.exitCode = report.status === 'fail' ? 1 : report.status === 'warn' ? 2 : 0;
    }
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
