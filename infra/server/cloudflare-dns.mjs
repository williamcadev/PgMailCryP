// SPDX-License-Identifier: Apache-2.0
import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import { readFile, lstat } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { validateInternetProfile } from './internet-profile.mjs';

const recordKey = (record) => `${record.type}:${record.name.toLowerCase().replace(/\.$/, '')}`;
function txtContent(value) {
  // DNS TXT presentation may split a long public key into quoted chunks.
  if (!/^"(?:[^"\\]|\\.)*"(?:\s+"(?:[^"\\]|\\.)*")*$/.test(value)) return value;
  return value.match(/"(?:[^"\\]|\\.)*"/g).map((chunk) => chunk.slice(1, -1).replace(/\\(\d{3}|.)/g, (_, escaped) => /^\d{3}$/.test(escaped) ? String.fromCharCode(Number(escaped)) : escaped)).join('');
}
const canonical = (record) => ({ type: record.type, name: record.name.toLowerCase().replace(/\.$/, ''), content: record.type === 'TXT' ? txtContent(record.content) : record.content.toLowerCase().replace(/\.$/, ''), ttl: record.ttl, ...(['A', 'AAAA', 'CNAME'].includes(record.type) ? { proxied: !!record.proxied } : {}) });
function stable(value) { if (Array.isArray(value)) return value.map(stable); if (value && typeof value === 'object') return Object.fromEntries(Object.keys(value).sort().map((key) => [key, stable(value[key])])); return value; }
const fingerprint = (value) => createHash('sha256').update(JSON.stringify(stable(value))).digest('hex');

export async function readCloudflareToken(path) {
  const info = await lstat(path);
  if (!info.isFile() || (info.mode & 0o077)) throw new Error('Cloudflare token must be a private regular file (chmod 600)');
  const token = (await readFile(path, 'utf8')).trim();
  if (!/^[A-Za-z0-9_-]{32,256}$/.test(token)) throw new Error('Invalid Cloudflare token file');
  return token;
}

export function cloudflareClient(token, fetchImpl = fetch) {
  return async (path, body) => {
    if (!/^\/zones(?:\?name=[a-z0-9.-]+|\/[a-f0-9]{32}(?:\/dns_records(?:\/batch)?)?(?:\?[^#]*)?)$/.test(path)) throw new Error('Cloudflare API path outside the selected DNS zone');
    let response;
    try { response = await fetchImpl(`https://api.cloudflare.com/client/v4${path}`, { method: body ? 'POST' : 'GET', redirect: 'error', signal: AbortSignal.timeout(15000), headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, ...(body ? { body: JSON.stringify(body) } : {}) }); }
    catch { throw new Error(body ? 'Cloudflare write outcome is unknown; read the zone again before retrying' : 'Cloudflare DNS request failed'); }
    if (!response.ok) throw new Error(`Cloudflare DNS HTTP ${response.status}${body ? '; read the zone before retrying the write' : ''}`);
    let data; try { data = await response.json(); } catch { throw new Error('Invalid Cloudflare DNS response; read the zone before retrying'); }
    if (!data.success) throw new Error('Cloudflare DNS operation was rejected');
    return data;
  };
}

/** Validate only the staged DNS records, never the withheld MX/SPF activation. */
export function stagedRecords(profileInput, planInput) {
  const profile = validateInternetProfile(profileInput), plan = planInput.dns ?? planInput;
  if (plan.version !== 1 || plan.status !== 'draft-not-published' || plan.domain !== profile.domain || plan.webOrigin !== profile.webOrigin || !Array.isArray(plan.records) || plan.records.length > 16) throw new Error('DNS plan does not match this installation');
  const records = [], seen = new Set();
  for (const item of plan.records) {
    if (!item || typeof item.name !== 'string' || typeof item.content !== 'string' || !Number.isInteger(item.ttl) || item.ttl < 60 || item.ttl > 86400) throw new Error('Invalid staged DNS record');
    const allowed = (item.type === 'TXT' && item.name === `${profile.dkimSelector}._domainkey.${profile.domain}` && /^v=DKIM1; k=rsa; p=[A-Za-z0-9+/]+=*$/.test(item.content))
      || (item.type === 'TXT' && item.name === `_dmarc.${profile.domain}` && item.content === 'v=DMARC1; p=none')
      || (item.type === 'A' && item.name === profile.smtpHostname && item.content === profile.publicIPv4 && isIP(item.content) === 4 && item.proxied === false)
      || (item.type === 'AAAA' && item.name === profile.smtpHostname && item.content === profile.publicIPv6 && isIP(item.content) === 6 && item.proxied === false);
    if (!allowed || seen.has(recordKey(item))) throw new Error('Staged DNS contains an unsupported, proxied, duplicate or cross-zone record');
    seen.add(recordKey(item)); records.push(canonical(item));
  }
  return records.sort((a, b) => recordKey(a).localeCompare(recordKey(b)));
}

export async function inspectCloudflareDns(profileInput, plan, api) {
  const profile = validateInternetProfile(profileInput), desired = stagedRecords(profile, plan);
  const zoneId = profile.cloudflare.zoneId;
  if (!zoneId) throw new Error('Select the Cloudflare zone ID in the private profile');
  const zone = (await api(`/zones/${zoneId}`)).result;
  if (!zone || zone.id !== zoneId || zone.name !== profile.domain || zone.status !== 'active') throw new Error('Cloudflare zone is inactive or belongs to another domain');
  const existing = [];
  for (let page = 1; page <= 100; page++) {
    const data = await api(`/zones/${zoneId}/dns_records?per_page=100&page=${page}`);
    if (!Array.isArray(data.result)) throw new Error('Invalid Cloudflare DNS listing');
    existing.push(...data.result);
    const pages = data.result_info?.total_pages;
    if (!Number.isInteger(pages) || pages < 0 || pages > 100) throw new Error('Incomplete Cloudflare DNS pagination');
    if (page >= pages) break;
  }
  const changes = desired.map((record) => {
    const candidates = existing.filter((item) => recordKey(item) === recordKey(record) || (item.name.toLowerCase().replace(/\.$/, '') === record.name && item.type === 'CNAME'));
    const matching = candidates.length === 1 && fingerprint(canonical(candidates[0])) === fingerprint(record);
    return { action: matching ? 'keep' : candidates.length ? 'conflict' : 'create', record, existing: candidates.map((item) => ({ id: item.id, ...canonical(item) })) };
  });
  const review = { version: 1, zoneId, domain: profile.domain, changes, mailActivation: 'withheld' };
  return { ...review, reviewHash: fingerprint(review), status: changes.some((item) => item.action === 'conflict') ? 'conflicts-require-review' : 'ready-for-explicit-staged-dns-publication' };
}

export async function publishStagedCloudflareDns(profile, plan, api, expectedHash) {
  if (!/^[a-f0-9]{64}$/.test(expectedHash ?? '')) throw new Error('Provide the exact DNS review hash before publishing');
  const review = await inspectCloudflareDns(profile, plan, api);
  if (review.reviewHash !== expectedHash) throw new Error('DNS zone or plan changed since review; inspect it again');
  if (review.changes.some((item) => item.action === 'conflict')) throw new Error('Existing DNS conflicts; no record was overwritten');
  const posts = review.changes.filter((item) => item.action === 'create').map((item) => item.record);
  if (posts.length) await api(`/zones/${review.zoneId}/dns_records/batch`, { posts });
  const after = await inspectCloudflareDns(profile, plan, api);
  if (!after.changes.every((item) => item.action === 'keep')) throw new Error('DNS publication not fully verified; inspect the zone before retrying');
  return { status: 'staged-dns-api-verified', created: posts.length, domain: review.domain, mailActivation: 'withheld', authoritativeDnsVerification: 'still-required' };
}

if (process.argv[1] && import.meta.url === pathToFileURL((await import('node:fs').then((fs) => { try { return fs.realpathSync(process.argv[1]); } catch { return process.argv[1]; } }))).href) {
  const args = process.argv.slice(2), flag = (name) => args[args.indexOf(name) + 1];
  try {
    if (!['check', 'publish-staged'].includes(args[0]) || !['--profile', '--plan', '--token-file'].every((name) => args.includes(name))) throw new Error('Usage: cloudflare-dns.mjs check|publish-staged --profile PRIVATE_JSON --plan PRIVATE_JSON --token-file PRIVATE_TOKEN [--review-hash SHA256]');
    const profile = JSON.parse(await readFile(flag('--profile'), 'utf8')), plan = JSON.parse(await readFile(flag('--plan'), 'utf8'));
    const api = cloudflareClient(await readCloudflareToken(flag('--token-file')));
    const result = args[0] === 'check' ? await inspectCloudflareDns(profile, plan, api) : await publishStagedCloudflareDns(profile, plan, api, flag('--review-hash'));
    console.log(JSON.stringify(result, null, 2));
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
