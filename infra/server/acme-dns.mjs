// SPDX-License-Identifier: Apache-2.0
// Certbot DNS-01 hooks over the Cloudflare API, so the SMTP certificate renews
// unattended. The token must be limited to Zone → DNS → Edit on this one zone;
// this script only ever touches the `_acme-challenge` TXT records it created.
//
//   certbot ... --manual-auth-hook    "node acme-dns.mjs auth    --token FILE"
//               --manual-cleanup-hook "node acme-dns.mjs cleanup --token FILE"
import { mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { promises as dns } from 'node:dns';
import { createHash } from 'node:crypto';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { readCloudflareToken } from './cloudflare-dns.mjs';

const API = 'https://api.cloudflare.com/client/v4';
const HOST = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const VALUE = /^[A-Za-z0-9_-]{43}$/; // base64url SHA-256, as ACME defines it

export function cloudflare(token, fetchImpl = fetch) {
  return async (method, path, body) => {
    if (!/^\/zones(?:\?name=[a-z0-9.-]+|\/[a-f0-9]{32}\/dns_records(?:\/[a-f0-9]{32})?)$/.test(path)) throw new Error('Cloudflare API path outside DNS records');
    const response = await fetchImpl(API + path, { method, redirect: 'error', signal: AbortSignal.timeout(15000), headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, ...(body ? { body: JSON.stringify(body) } : {}) });
    const data = await response.json().catch(() => ({}));
    if (!response.ok || !data.success) throw new Error(`Cloudflare DNS ${method} refused (HTTP ${response.status})`);
    return data.result;
  };
}

/** The closest enclosing zone the token can see. */
async function zoneOf(api, domain) {
  const labels = domain.split('.');
  for (let i = 0; i < labels.length - 1; i++) {
    const [zone] = await api('GET', `/zones?name=${labels.slice(i).join('.')}`);
    if (zone?.id) return zone.id;
  }
  throw new Error(`No Cloudflare zone for ${domain} is visible to this token`);
}

const pendingFile = (dir, domain, value) => join(dir, `${createHash('sha256').update(`${domain} ${value}`).digest('hex').slice(0, 24)}.json`);

export async function publishChallenge({ api, domain, value, pendingDir, resolveTxt = publicTxt, wait = 10_000, attempts = 90, settle = 20_000 }) {
  if (!HOST.test(domain) || !VALUE.test(value)) throw new Error('Unexpected certbot domain or validation value');
  const zone = await zoneOf(api, domain), name = `_acme-challenge.${domain}`;
  const record = await api('POST', `/zones/${zone}/dns_records`, { type: 'TXT', name, content: value, ttl: 60, comment: 'PgMailCryP ACME, removed after validation' });
  await mkdir(pendingDir, { recursive: true, mode: 0o700 });
  await writeFile(pendingFile(pendingDir, domain, value), JSON.stringify({ zone, id: record.id }), { mode: 0o600 });
  for (let i = 0; i < attempts; i++) {
    // Let's Encrypt asks the authoritative servers itself; a short margin
    // covers anycast nodes that answer a moment after the ones we asked.
    if ((await resolveTxt(name).catch(() => [])).flat().includes(value)) { await delay(settle); return { visible: true }; }
    await delay(wait);
  }
  throw new Error(`${name} did not become visible in public DNS`);
}

export async function removeChallenge({ api, domain, value, pendingDir }) {
  const file = pendingFile(pendingDir, domain, value);
  let pending;
  try { pending = JSON.parse(await readFile(file, 'utf8')); } catch { return { removed: false }; }
  if (!/^[a-f0-9]{32}$/.test(pending.zone ?? '') || !/^[a-f0-9]{32}$/.test(pending.id ?? '')) throw new Error('Corrupt pending ACME record');
  await api('DELETE', `/zones/${pending.zone}/dns_records/${pending.id}`);
  await rm(file, { force: true });
  return { removed: true };
}

/** Values seen by every authoritative server of the zone and by two public
 * resolvers. 1.1.1.1 alone answers Cloudflare zones before every
 * authoritative node does, which made Let's Encrypt read a stale record. */
async function publicTxt(name) {
  const ask = async (servers) => { const resolver = new dns.Resolver({ timeout: 5000, tries: 2 }); resolver.setServers(servers); return (await resolver.resolveTxt(name)).flat(); };
  const labels = name.split('.');
  let nameservers = [];
  for (let i = 1; i < labels.length - 1 && !nameservers.length; i++) nameservers = await dns.resolveNs(labels.slice(i).join('.')).catch(() => []);
  if (!nameservers.length) throw new Error(`No authoritative servers found for ${name}`);
  const addresses = (await Promise.all(nameservers.map((host) => dns.resolve4(host).catch(() => [])))).flat();
  if (!addresses.length) throw new Error(`Authoritative servers for ${name} have no IPv4 address`);
  const answers = await Promise.all([['1.1.1.1'], ['8.8.8.8'], ...addresses.map((address) => [address])].map((servers) => ask(servers).catch(() => [])));
  return [answers.reduce((common, values) => common.filter((value) => values.includes(value)))];
}

if (process.argv[1] && import.meta.url === pathToFileURL((await import('node:fs').then((fs) => { try { return fs.realpathSync(process.argv[1]); } catch { return process.argv[1]; } }))).href) {
  process.umask(0o077);
  const [command, ...args] = process.argv.slice(2);
  const flag = (name) => { const index = args.indexOf(name); return index < 0 ? undefined : args[index + 1]; };
  try {
    const tokenFile = flag('--token');
    if (!['auth', 'cleanup'].includes(command) || !tokenFile) throw new Error('Usage: acme-dns.mjs auth|cleanup --token CLOUDFLARE_TOKEN_FILE');
    const domain = process.env.CERTBOT_DOMAIN?.replace(/^\*\./, '') ?? '', value = process.env.CERTBOT_VALIDATION ?? '';
    const api = cloudflare(await readCloudflareToken(tokenFile));
    const pendingDir = join(resolve(tokenFile, '..'), 'acme-pending');
    const result = command === 'auth' ? await publishChallenge({ api, domain, value, pendingDir }) : await removeChallenge({ api, domain, value, pendingDir });
    console.log(JSON.stringify(result));
  } catch (error) { console.error(`acme-dns: ${error.message}`); process.exitCode = 1; }
}
