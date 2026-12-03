// SPDX-License-Identifier: Apache-2.0
import { access, chmod, lstat, mkdir, readFile, readdir, rename, rm, writeFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { stalwartClient } from '../local/stalwart-config.mjs';
import { validateInternetProfile } from './internet-profile.mjs';
import { configureStalwartInbound, inboundPlan, verifyPublicSmtpCertificate } from './stalwart-inbound.mjs';

const folderOf = (state) => join(state, 'smtp-receive');
const missing = (error) => { if (error.code === 'ENOENT') return undefined; throw error; };

export async function readReceipt(state) {
  const config = await readFile(join(folderOf(state), 'config.json'), 'utf8').then(JSON.parse).catch(missing);
  if (!config) return undefined;
  if (config.version !== 1 || !/^[a-f0-9]{16}$/.test(config.certificate ?? '')) throw new Error('Unsupported SMTP receipt configuration');
  const tls = join(folderOf(state), config.certificate);
  return { profile: validateInternetProfile(config.profile), certFile: join(tls, 'server.crt'), keyFile: join(tls, 'server.key') };
}

/** All local checks, with no write: safe before a backup or an outage. */
export async function planReceipt({ domain, smtpTransport, smtpTunnel, profile, certFile, keyFile, verify = verifyPublicSmtpCertificate }) {
  profile = validateInternetProfile(profile);
  if (profile.domain !== domain) throw new Error('The Internet profile belongs to another domain');
  if (smtpTransport?.mode === 'local') throw new Error('SMTP receipt requires direct or vps transport; use --smtp-receive off to close it');
  const network = smtpTransport?.mode === 'direct' ? smtpTransport : smtpTunnel;
  inboundPlan(profile, network);
  if (!certFile || !keyFile) throw new Error('SMTP receipt requires --smtp-cert and --smtp-key');
  const info = await lstat(keyFile);
  // Certbot "live" files are links to private regular files.
  if (!info.isFile() && !info.isSymbolicLink()) throw new Error('Invalid SMTP TLS key file');
  const cert = await readFile(certFile, 'utf8'), key = await readFile(keyFile, 'utf8');
  const { fingerprint, expires } = await verify(cert, key, profile.smtpHostname);
  return { profile, network, cert, key, fingerprint, expires };
}

/** The pair is written to a new private folder, then selected by one rename:
 * an interruption can never mix an old key with a new certificate. */
export async function saveReceipt(state, plan) {
  const folder = folderOf(state), certificate = randomBytes(8).toString('hex');
  await mkdir(join(folder, certificate), { recursive: true, mode: 0o700 });
  await chmod(folder, 0o700);
  await writeFile(join(folder, certificate, 'server.crt'), plan.cert, { flag: 'wx', mode: 0o600 });
  await writeFile(join(folder, certificate, 'server.key'), plan.key, { flag: 'wx', mode: 0o600 });
  const next = join(folder, `.config-${randomBytes(8).toString('hex')}`);
  await writeFile(next, JSON.stringify({ version: 1, profile: plan.profile, certificate }) + '\n', { flag: 'wx', mode: 0o600 });
  await rename(next, join(folder, 'config.json'));
  for (const name of await readdir(folder)) if (/^[a-f0-9]{16}$/.test(name) && name !== certificate) await rm(join(folder, name), { recursive: true });
  return readReceipt(state);
}

export async function disableReceipt(state) { await rm(join(folderOf(state), 'config.json'), { force: true }); }

export function receiptRuntime(state, installation) {
  const compose = (args, input, capture = false) => new Promise((accept, reject) => {
    const child = spawn('docker', ['compose', '-f', join(state, 'compose.json'), ...args], { stdio: [input === undefined ? 'ignore' : 'pipe', capture ? 'pipe' : 'inherit', capture ? 'pipe' : 'inherit'] });
    let output = '', errors = '';
    child.stdout?.on('data', (chunk) => { output += chunk; }); child.stderr?.on('data', (chunk) => { errors += chunk; });
    child.once('error', reject);
    child.once('close', (code) => (code === 0 ? accept(output.trim()) : reject(new Error(errors.trim().split('\n').at(-1) || `Docker command failed (${code})`))));
    if (input !== undefined) { child.stdin.on('error', () => {}); child.stdin.end(input); }
  });
  return {
    url: `http://127.0.0.1:${installation.adminPort}`,
    restart: () => compose(['restart', 'stalwart']),
    execNode: (source, args = []) => compose(['exec', '-T', 'app', 'node', '--input-type=module', '-', ...args], source, true),
  };
}

// The token stays inside the application container: never in argv or output.
const hookCheck = `
import { readFile } from 'node:fs/promises';
const { STALWART_INGRESS_TOKEN: token } = JSON.parse(await readFile('/runtime/secrets.json', 'utf8'));
const response = await fetch('http://127.0.0.1:8787/ingress/stalwart/recipient', { method: 'POST', signal: AbortSignal.timeout(10000), headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' }, body: JSON.stringify({ context: { stage: 'rcpt', protocol: { version: 1 } }, envelope: { to: [{ address: 'foreign@external.invalid' }] } }) });
const content = await fetch('http://127.0.0.1:8787/ingress/stalwart/content', { method: 'POST', signal: AbortSignal.timeout(10000), headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' }, body: JSON.stringify({ context: { stage: 'data', protocol: { version: 1 } }, message: { headers: [['Content-Type', ' text/plain']], contents: 'probe', size: 5 } }) });
console.log(JSON.stringify({ status: response.status, body: await response.json(), content: { status: content.status, body: await content.json().catch(() => null) } }));`;

async function closeListener(client) {
  const ids = ((await client('NetworkListener', 'get')).list ?? []).filter((item) => item.name === 'pgmailcryp-internet').map((item) => item.id);
  if (ids.length) await client('NetworkListener', 'set', { destroy: ids });
}

/** Open the listener, then require a live check of what Stalwart really does.
 * Any failure removes the listener: remote servers keep and retry their mail. */
export async function applyReceipt({ state, plan, runtime, configure = configureStalwartInbound, client, attempts = 30, pause = 2000 }) {
  const saved = await readReceipt(state);
  if (!saved) throw new Error('SMTP receipt is not configured');
  const credentialFile = join(state, 'stalwart-admin.json');
  if (!client) { const { username, password } = JSON.parse(await readFile(credentialFile, 'utf8')); client = stalwartClient(runtime.url, username, password); }
  const { STALWART_INGRESS_TOKEN: ingressToken } = JSON.parse(await readFile(join(state, 'secrets.json'), 'utf8'));
  const host = plan.network.mode === 'direct' ? '127.0.0.1' : plan.network.originAddress;
  const source = await readFile(new URL('./smtp-receive-check.mjs', import.meta.url), 'utf8');
  const retry = async (action) => { for (let left = attempts; ; left--) { try { return await action(); } catch (error) { if (left <= 1) throw error; await delay(pause); } } };
  const probeHook = async () => JSON.parse(await runtime.execNode(hookCheck));
  // Nothing has changed yet: an application outage must not close receipt that
  // is already open (Stalwart safely defers recipients meanwhile).
  try { await retry(probeHook); await retry(() => client('Domain', 'get')); }
  catch (error) { throw new Error(`Recipient check or Stalwart is unavailable; receipt left unchanged: ${error.message}`); }
  try {
    await configure({ url: runtime.url, credentialFile, profile: plan.profile, tunnel: plan.network, certFile: saved.certFile, keyFile: saved.keyFile, ingressToken, managedFile: join(state, 'stalwart-inbound.json'), probeHook });
    await runtime.restart();
    await retry(() => client('Domain', 'get'));
    await retry(() => runtime.execNode(source, ['check-receipt', host, '25', plan.profile.smtpHostname, plan.fingerprint]));
  } catch (error) {
    try {
      await retry(() => closeListener(client));
      await runtime.restart();
    } catch { throw new Error(`SMTP receipt check failed (${error.message}) and closing it could not be confirmed. Stop it now: docker compose -f ${join(state, 'compose.json')} stop stalwart`); }
    throw new Error(`SMTP receipt was closed again: ${error.message}`);
  }
  return { status: 'receipt-open-internet-tests-required', fingerprint: plan.fingerprint, expires: plan.expires };
}

/** Certbot deploy hook: install an already renewed pair, then check it live. */
export async function renewReceiptCertificate({ state, certFile, keyFile, verify, apply = applyReceipt }) {
  state = resolve(state);
  const installation = JSON.parse(await readFile(join(state, 'installation.json'), 'utf8'));
  const current = await readReceipt(state);
  if (!current) throw new Error('SMTP receipt is not enabled for this installation');
  const plan = await planReceipt({ ...installation, profile: current.profile, certFile, keyFile, ...(verify ? { verify } : {}) });
  // Same lock as backups: never change Stalwart while its data is being copied.
  const lock = join(state, '.maintenance-lock');
  try { await mkdir(lock, { mode: 0o700 }); } catch (error) { if (error.code === 'EEXIST') throw new Error('Installation maintenance is in progress; retry the renewal afterwards'); throw error; }
  try {
    await writeFile(join(lock, 'operation.json'), JSON.stringify({ operation: 'smtp-certificate', pid: process.pid, started: new Date().toISOString() }), { mode: 0o600 });
    await saveReceipt(state, plan);
    return await apply({ state, plan, runtime: receiptRuntime(state, installation) });
  } finally { await rm(lock, { recursive: true, force: true }); }
}

if (process.argv[1] && import.meta.url === pathToFileURL((await import('node:fs').then((fs) => { try { return fs.realpathSync(process.argv[1]); } catch { return process.argv[1]; } }))).href) {
  process.umask(0o077);
  const args = process.argv.slice(2);
  const flag = (name) => { const index = args.indexOf(name); return index < 0 ? undefined : args[index + 1]; };
  try {
    if (args[0] !== 'renew-certificate' || !flag('--state') || !flag('--smtp-cert') || !flag('--smtp-key')) throw new Error('Usage: smtp-receive.mjs renew-certificate --state STATE --smtp-cert FULLCHAIN --smtp-key PRIVATE_KEY');
    await access(resolve(flag('--state')));
    console.log(JSON.stringify(await renewReceiptCertificate({ state: flag('--state'), certFile: flag('--smtp-cert'), keyFile: flag('--smtp-key') })));
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
