// SPDX-License-Identifier: Apache-2.0
// External sending: off (default), prepared (DKIM and DNS list, nothing leaves)
// or on. The bridge accepts only OpenPGP messages in every mode.
import { access, chmod, mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import { Resolver } from 'node:dns/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { closedStrategy, stalwartClient } from '../local/stalwart-config.mjs';
import { ensureDkimKey, internetDnsPlan, internetOutboundPlan, validateInternetProfile } from './internet-profile.mjs';
import { stageStalwartInternet } from './stalwart-internet.mjs';

export const sendModes = ['off', 'prepare', 'on'];
const folderOf = (state) => join(state, 'smtp-send');
export const dkimKeyFile = (state) => join(folderOf(state), 'dkim.key');
export const dnsFile = (state) => join(folderOf(state), 'dns.json');

async function replace(path, value) {
  const next = `${path}.${randomBytes(8).toString('hex')}`;
  await writeFile(next, JSON.stringify(value, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
  await rename(next, path);
}

export async function readSend(state) {
  let config;
  try { config = JSON.parse(await readFile(join(folderOf(state), 'config.json'), 'utf8')); } catch (error) { if (error.code === 'ENOENT') return 'off'; throw error; }
  if (config.version !== 1 || !['prepare', 'on'].includes(config.mode)) throw new Error('Unsupported SMTP sending configuration');
  return config.mode;
}

/** The DKIM key is kept when sending is turned off: its DNS record may stay. */
export async function saveSend(state, mode) {
  if (!sendModes.includes(mode)) throw new Error('Choose --smtp-send off, prepare or on');
  const path = join(folderOf(state), 'config.json');
  if (mode === 'off') return rm(path, { force: true });
  await mkdir(folderOf(state), { recursive: true, mode: 0o700 });
  await chmod(folderOf(state), 0o700);
  await replace(path, { version: 1, mode });
}

/** Every public record needed to receive and send, including MX and SPF. */
export function mailRecords(profile, publicKey) {
  const { records, mailActivation } = internetDnsPlan(profile, publicKey);
  if (!mailActivation.spf) throw new Error('Sending requires direct delivery from a public IPv4');
  return [...records, mailActivation.spf, mailActivation.mx];
}

/** Create or reuse the DKIM key and write the DNS list. Publishes nothing. */
export async function prepareSend(state, profile) {
  profile = validateInternetProfile(profile);
  if (profile.outbound.mode !== 'direct' || !profile.publicIPv4 || profile.publicIPv6) throw new Error('Sending requires direct delivery from a public IPv4 and no IPv6');
  const publicKey = await ensureDkimKey(dkimKeyFile(state));
  const records = mailRecords(profile, publicKey);
  await replace(dnsFile(state), { version: 1, status: 'to-publish-manually', records });
  return { publicKey, records };
}

const host = (value) => value.toLowerCase().replace(/\.$/, '');
async function inspectDns(resolver, profile, publicKey) {
  const problems = [];
  const read = async (label, action) => {
    try { return await action(); }
    catch (error) {
      if (!['ENODATA', 'ENOTFOUND'].includes(error.code)) throw error;
      return [];
    }
  };
  const txt = async (name) => (await read(name, () => resolver.resolveTxt(name))).map((chunks) => chunks.join(''));
  const same = (found, expected) => found.length === 1 && found[0] === expected;
  if (!same(await read('A', () => resolver.resolve4(profile.smtpHostname)), profile.publicIPv4)) problems.push(`A ${profile.smtpHostname}`);
  if ((await read('AAAA', () => resolver.resolve6(profile.smtpHostname))).length) problems.push(`AAAA ${profile.smtpHostname} (à retirer)`);
  if (!same((await read('PTR', () => resolver.reverse(profile.publicIPv4))).map(host), profile.smtpHostname)) problems.push(`PTR ${profile.publicIPv4}`);
  if (!same((await read('MX', () => resolver.resolveMx(profile.domain))).map((item) => host(item.exchange)), profile.smtpHostname)) problems.push(`MX ${profile.domain}`);
  const spf = (await txt(profile.domain)).filter((value) => /^v=spf1(?: |$)/i.test(value));
  // Two SPF records are a permanent error; a permissive ending protects nothing.
  if (spf.length !== 1 || !spf[0].toLowerCase().split(/\s+/).includes(`ip4:${profile.publicIPv4}`) || !/\s[-~]all$/i.test(spf[0].trim())) problems.push(`SPF ${profile.domain}`);
  const dkimName = `${profile.dkimSelector}._domainkey.${profile.domain}`;
  const dkim = (await txt(dkimName)).map((value) => Object.fromEntries(value.split(';').map((tag) => tag.trim().split(/=(.*)/s).slice(0, 2)).filter(([name]) => name)));
  if (dkim.length !== 1 || dkim[0].p?.replace(/\s/g, '') !== publicKey || (dkim[0].k && dkim[0].k.trim() !== 'rsa')) problems.push(`DKIM ${dkimName}`);
  if ((await txt(`_dmarc.${profile.domain}`)).filter((value) => /^v=DMARC1\s*;/i.test(value)).length !== 1) problems.push(`DMARC _dmarc.${profile.domain}`);
  return problems;
}

/** Recipients use many resolvers. Two must independently see every record. */
export async function verifyMailDns(profile, publicKey, { servers = ['1.1.1.1', '8.8.8.8', '9.9.9.9', '208.67.222.222'], create } = {}) {
  create ??= (server) => { const resolver = new Resolver({ timeout: 4000, tries: 2 }); resolver.setServers([server]); return resolver; };
  const results = await Promise.all(servers.map(async (server) => {
    try { return { server, problems: await inspectDns(create(server), profile, publicKey) }; }
    catch { return { server, unavailable: true }; }
  }));
  const complete = results.filter((item) => item.problems?.length === 0).length;
  const missing = [...new Set(results.flatMap((item) => item.problems ?? []))];
  return { verified: complete >= 2, complete, missing };
}

/** Before any change: prepared key, matching public DNS, then real outgoing
 * port 25 from the mail containers (through the tunnel in VPS mode). */
export async function checkBeforeSend({ state, profile, runtime, verifyDns = verifyMailDns }) {
  await access(dkimKeyFile(state)).catch(() => { throw new Error('Run --smtp-send prepare first, then publish its DNS records'); });
  const { publicKey } = await prepareSend(state, profile);
  const dns = await verifyDns(profile, publicKey);
  if (!dns.verified) throw new Error(`Sending stays closed. DNS is missing, incorrect or not yet visible: ${dns.missing.join(', ') || 'no answer from two public resolvers'}. Expected records: ${dnsFile(state)}`);
  const source = await readFile(new URL('./smtp-probe.mjs', import.meta.url), 'utf8');
  const probe = JSON.parse(await runtime.execNode(`${source}\nconsole.log(JSON.stringify({ status: (await probeOutbound()).status }));`));
  if (probe.status !== 'open') throw new Error(`Sending stays closed: outgoing port 25 is ${probe.status} from the mail server`);
}

/** Run after the base configuration, which always closes the external route.
 * `on` selects the verified-TLS route only once DKIM signing is in place. */
export async function applySend({ state, mode, profile, runtime, client, stage = stageStalwartInternet, attempts = 30, pause = 2000 }) {
  if (mode === 'off') return { status: 'off' };
  const credentialFile = join(state, 'stalwart-admin.json');
  if (!client) { const { username, password } = JSON.parse(await readFile(credentialFile, 'utf8')); client = stalwartClient(runtime.url, username, password); }
  const { records } = await prepareSend(state, profile);
  const retry = async (action) => { for (let left = attempts; ; left--) { try { return await action(); } catch (error) { if (left <= 1) throw error; await delay(pause); } } };
  const select = async (strategy) => {
    await client('MtaOutboundStrategy', 'set', { update: { singleton: strategy } });
    const reload = await client('Action', 'set', { create: { reload: { '@type': 'ReloadSettings' } } });
    if (Object.keys(reload.created?.reload?.warnings ?? {}).length) throw new Error('Stalwart reload warnings');
  };
  await retry(() => client('Domain', 'get'));
  await stage({ url: runtime.url, credentialFile, profile, dkimKeyFile: dkimKeyFile(state) });
  if (mode === 'prepare') return { status: 'prepared', records };
  const plan = internetOutboundPlan(profile);
  try {
    await select(plan.strategy);
    await runtime.restart();
    const read = async (object) => (await client(object, 'get', { ids: ['singleton'] })).list?.[0] ?? {};
    const { route, tls } = await retry(() => read('MtaOutboundStrategy'));
    const { dkimSignDomain } = await read('MtaStageData');
    // Only these two choices: the connection strategy is legitimately 'default'.
    if (route?.else !== "'pgmailcryp-internet'" || tls?.else !== "'pgmailcryp-internet'" || !JSON.stringify(dkimSignDomain ?? '').includes('sender_domain')) throw new Error('Stalwart did not keep the signed, verified-TLS route');
  } catch (error) {
    try { await retry(() => select(closedStrategy(profile.domain))); await runtime.restart(); }
    catch { throw new Error(`External sending failed (${error.message}) and closing it could not be confirmed. Keep the bridge stopped and inspect Stalwart`); }
    throw new Error(`External sending was closed again: ${error.message}`);
  }
  return { status: 'on', records };
}
