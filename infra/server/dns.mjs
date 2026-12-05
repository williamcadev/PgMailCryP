// SPDX-License-Identifier: Apache-2.0
// Every public DNS record the installation needs, published through the
// zone-scoped Cloudflare token (DNS only, never proxied):
//
//   node infra/server/dns.mjs plan  --state STATE --token-file TOKEN [--dmarc none|quarantine|reject]
//   node infra/server/dns.mjs apply --state STATE --token-file TOKEN --review-hash HASH [--dmarc …]
//   node infra/server/dns.mjs verify --state STATE
//
// `plan` changes nothing and prints the difference and its hash. `apply`
// re-reads the zone, refuses if anything moved since the plan, writes only the
// records this installation owns, then waits until public resolvers see them.
// The DMARC policy is never changed implicitly: without --dmarc the published
// policy is kept (quarantine when none exists yet).
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { Resolver } from 'node:dns/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { realpathSync } from 'node:fs';
import { cloudflareClient, readCloudflareToken } from './cloudflare-dns.mjs';

const name = (value) => value.toLowerCase().replace(/\.$/, '');
const unquote = (value) => /^".*"$/s.test(value.trim()) ? value.trim().match(/"(?:[^"\\]|\\.)*"/g).map((part) => part.slice(1, -1).replace(/\\(.)/g, '$1')).join('') : value;
/** TXT records share a name; each family (SPF, DKIM, DMARC, MTA-STS) is one record. */
const family = (record) => record.type !== 'TXT' ? record.type : (/^v=(spf1|DKIM1|DMARC1|STSv1)\b/i.exec(unquote(record.content))?.[1] ?? 'other').toLowerCase();
const slot = (record) => `${record.type}:${name(record.name)}:${family(record)}`;
const same = (a, b) => a.type === b.type && name(a.name) === name(b.name)
  && (a.type === 'TXT' ? unquote(a.content) === unquote(b.content) : name(a.content) === name(b.content))
  && (a.type !== 'MX' || Number(a.priority) === Number(b.priority))
  && (!['A', 'AAAA'].includes(a.type) || !b.proxied);
const hash = (value) => createHash('sha256').update(JSON.stringify(value)).digest('hex');
export const DMARC_POLICIES = ['none', 'quarantine', 'reject'];
const dmarcPolicy = (content) => /;\s*p=(none|quarantine|reject)\b/i.exec(unquote(content ?? ''))?.[1]?.toLowerCase();

/** What the installation needs, from its own files. */
export async function desiredRecords(state, { dmarc, current = [] } = {}) {
  const installation = JSON.parse(await readFile(join(state, 'installation.json'), 'utf8'));
  const profile = JSON.parse(await readFile(join(state, 'smtp-receive', 'config.json'), 'utf8')).profile;
  const plan = JSON.parse(await readFile(join(state, 'smtp-send', 'dns.json'), 'utf8'));
  if (!profile?.domain || !profile.publicIPv4) throw new Error('No Internet SMTP profile in this installation');
  if (dmarc && !DMARC_POLICIES.includes(dmarc)) throw new Error(`--dmarc takes ${DMARC_POLICIES.join(', ')}`);
  const published = dmarcPolicy(current.find((item) => item.type === 'TXT' && name(item.name) === `_dmarc.${profile.domain}` && family(item) === 'dmarc1')?.content);
  // No rua/ruf: aggregate reports arrive as plaintext mail, which is refused.
  const policy = dmarc ?? published ?? 'quarantine';
  const records = plan.records.map((record) => ({ type: record.type, name: name(record.name), content: record.content, ttl: record.ttl ?? 3600, ...(record.type === 'MX' ? { priority: record.priority ?? 10 } : {}), ...(['A', 'AAAA'].includes(record.type) ? { proxied: false } : {}) }))
    .map((record) => family(record) === 'dmarc1' ? { ...record, content: `v=DMARC1; p=${policy}` } : record);
  if (installation.wkd?.enabled) {
    records.push({ type: 'A', name: name(installation.wkd.host), content: profile.publicIPv4, ttl: 3600, proxied: false });
    if (installation.wkd.mtaSts) {
      records.push({ type: 'A', name: `mta-sts.${profile.domain}`, content: profile.publicIPv4, ttl: 3600, proxied: false });
      records.push({ type: 'TXT', name: `_mta-sts.${profile.domain}`, content: `v=STSv1; id=${installation.wkd.mtaSts.id}`, ttl: 3600 });
    }
  }
  return { domain: profile.domain, zoneId: profile.cloudflare?.zoneId, records: records.sort((a, b) => slot(a).localeCompare(slot(b))) };
}

/** Difference between what is needed and the zone, record by record. */
export function diffRecords(desired, existing) {
  return desired.map((record) => {
    const cname = existing.filter((item) => item.type === 'CNAME' && name(item.name) === record.name);
    const found = existing.filter((item) => slot(item) === slot(record));
    if (cname.length) return { action: 'conflict', reason: 'CNAME at this name', record, existing: cname };
    // Several records of one family (two SPF, two MX targets) need a person.
    if (found.length > 1 && !(record.type === 'MX' && found.some((item) => same(record, item)))) return { action: 'conflict', reason: `${found.length} records of this kind`, record, existing: found };
    if (found.some((item) => same(record, item))) return { action: 'keep', record, existing: found };
    return found.length ? { action: 'update', record, existing: found } : { action: 'create', record, existing: [] };
  });
}

async function zone(api, zoneId, domain) {
  // The profile may omit the zone ID: the token sees exactly one zone by name.
  zoneId ||= (await api(`/zones?name=${domain}`)).result?.[0]?.id;
  if (!/^[a-f0-9]{32}$/.test(zoneId ?? '')) throw new Error(`No Cloudflare zone for ${domain} is visible to this token`);
  const info = (await api(`/zones/${zoneId}`)).result;
  if (info?.name !== domain || info.status !== 'active') throw new Error('The Cloudflare zone is inactive or belongs to another domain');
  const records = [];
  for (let page = 1; page <= 50; page++) {
    const data = await api(`/zones/${zoneId}/dns_records?per_page=100&page=${page}`);
    records.push(...data.result);
    if (page >= (data.result_info?.total_pages ?? 1)) break;
  }
  return { zoneId, records };
}

export async function planDns({ state, api, dmarc }) {
  const first = await desiredRecords(state);
  const { zoneId, records: existing } = await zone(api, first.zoneId, first.domain);
  const { records, domain } = await desiredRecords(state, { dmarc, current: existing });
  const changes = diffRecords(records, existing);
  const review = changes.map(({ action, record, existing: found }) => ({ action, record, existing: found.map((item) => ({ id: item.id, type: item.type, content: item.content, proxied: !!item.proxied, priority: item.priority })) }));
  return { domain, zoneId, changes, reviewHash: hash(review) };
}

export async function applyDns({ state, api, dmarc, reviewHash, verify = verifyDns }) {
  const plan = await planDns({ state, api, dmarc });
  if (plan.reviewHash !== reviewHash) throw new Error('The zone or the installation changed since the plan; run plan again and review it');
  const conflicts = plan.changes.filter((item) => item.action === 'conflict');
  if (conflicts.length) throw new Error(`Resolve by hand first: ${conflicts.map((item) => `${item.record.type} ${item.record.name} (${item.reason})`).join('; ')}`);
  const posts = plan.changes.filter((item) => item.action === 'create').map((item) => item.record);
  const patches = plan.changes.filter((item) => item.action === 'update').map((item) => ({ id: item.existing[0].id, ...item.record }));
  if (posts.length || patches.length) await api(`/zones/${plan.zoneId}/dns_records/batch`, { posts, patches });
  const after = await planDns({ state, api, dmarc });
  const pending = after.changes.filter((item) => item.action !== 'keep');
  if (pending.length) throw new Error(`Cloudflare does not show every record yet: ${pending.map((item) => `${item.record.type} ${item.record.name}`).join(', ')}`);
  return { created: posts.length, updated: patches.length, public: await verify(state, { dmarc }) };
}

/** Two independent public resolvers must see every record. */
export async function verifyDns(state, { dmarc, servers = ['1.1.1.1', '8.8.8.8', '9.9.9.9'], attempts = 30, pause = 10_000, create } = {}) {
  create ??= (server) => { const resolver = new Resolver({ timeout: 4000, tries: 2 }); resolver.setServers([server]); return resolver; };
  let missing = [];
  for (let attempt = 1; attempt <= attempts; attempt++) {
    const results = await Promise.all(servers.map(async (server) => {
      const resolver = create(server);
      const seen = [];
      const { records } = await desiredRecords(state, { dmarc: dmarc ?? 'quarantine' });
      for (const record of records) {
        const answer = await (record.type === 'A' ? resolver.resolve4(record.name).then((list) => list.map((content) => ({ content })))
          : record.type === 'MX' ? resolver.resolveMx(record.name).then((list) => list.map((item) => ({ content: item.exchange, priority: item.priority })))
          : resolver.resolveTxt(record.name).then((list) => list.map((parts) => ({ content: parts.join('') })))).catch(() => []);
        // DMARC is checked by family only when no policy was asked for.
        const ok = answer.some((item) => same(record, { ...record, ...item, proxied: false }) || (!dmarc && family(record) === 'dmarc1' && /^v=DMARC1/i.test(item.content)));
        if (!ok) seen.push(`${record.type} ${record.name}`);
      }
      return seen;
    }));
    const complete = results.filter((list) => list.length === 0).length;
    missing = [...new Set(results.flat())];
    if (complete >= 2) return { verified: true, resolvers: complete };
    if (attempt < attempts) await new Promise((done) => setTimeout(done, pause));
  }
  return { verified: false, missing };
}

function show(plan) {
  const lines = [`Zone ${plan.domain}`];
  for (const item of plan.changes) {
    const r = item.record, target = `${r.type.padEnd(4)} ${r.name}`;
    const value = `${r.type === 'MX' ? `${r.priority} ` : ''}${r.content.length > 70 ? `${r.content.slice(0, 67)}…` : r.content}`;
    if (item.action === 'keep') lines.push(`  = ${target}`);
    else if (item.action === 'create') lines.push(`  + ${target}  ${value}`);
    else if (item.action === 'update') lines.push(`  ~ ${target}  ${item.existing[0].content.slice(0, 60)}  →  ${value}`);
    else lines.push(`  ! ${target}  ${item.reason} — à régler à la main`);
  }
  return lines.join('\n');
}

const isMain = (() => { try { return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href; } catch { return false; } })();
if (isMain) {
  const [command, ...args] = process.argv.slice(2);
  const flag = (key) => { const index = args.indexOf(key); return index < 0 ? undefined : args[index + 1]; };
  try {
    const state = flag('--state');
    if (!state || !['plan', 'apply', 'verify'].includes(command)) throw new Error('Usage: dns.mjs plan|apply|verify --state STATE [--token-file TOKEN] [--dmarc none|quarantine|reject] [--review-hash HASH]');
    if (command === 'verify') {
      const result = await verifyDns(state, { dmarc: flag('--dmarc'), attempts: 1 });
      console.log(result.verified ? `DNS public vérifié (${result.resolvers} résolveurs).` : `Manquant ou différent : ${result.missing.join(', ')}`);
      if (!result.verified) process.exitCode = 1;
    } else {
      const api = cloudflareClient(await readCloudflareToken(flag('--token-file') ?? ''));
      if (command === 'plan') {
        const plan = await planDns({ state, api, dmarc: flag('--dmarc') });
        console.log(show(plan));
        const todo = plan.changes.filter((item) => item.action === 'create' || item.action === 'update').length;
        console.log(todo ? `\n${todo} changement(s). Pour appliquer exactement ceci :\n  node infra/server/dns.mjs apply --state ${state} --token-file ${flag('--token-file')}${flag('--dmarc') ? ` --dmarc ${flag('--dmarc')}` : ''} --review-hash ${plan.reviewHash}` : '\nRien à changer.');
      } else {
        const result = await applyDns({ state, api, dmarc: flag('--dmarc'), reviewHash: flag('--review-hash') });
        console.log(`Cloudflare : ${result.created} créé(s), ${result.updated} modifié(s). ${result.public.verified ? `Visible publiquement (${result.public.resolvers} résolveurs).` : `Pas encore visible partout : ${result.public.missing.join(', ')}`}`);
        if (!result.public.verified) process.exitCode = 1;
      }
    }
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
