// SPDX-License-Identifier: Apache-2.0
import { readFile } from 'node:fs/promises';
import { createPublicKey } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { stalwartClient } from '../local/stalwart-config.mjs';
import { validateInternetProfile, ensureDkimKey, internetOutboundPlan } from './internet-profile.mjs';

/** Stage DKIM and a strict Internet route without selecting that route. */
export async function stageStalwartInternet({ url, credentialFile, profile, dkimKeyFile }) {
  profile = validateInternetProfile(profile);
  const publicKey = await ensureDkimKey(dkimKeyFile);
  const credentials = JSON.parse(await readFile(credentialFile, 'utf8'));
  const client = stalwartClient(url, credentials.username, credentials.password);
  const before = (await client('MtaOutboundStrategy', 'get', { ids: ['singleton'] })).list;
  if (JSON.stringify(before).includes('pgmailcryp-internet')) throw new Error('Managed Internet route is already selected; inspect the active installation before changing it');
  const domain = (await client('Domain', 'get')).list.find((item) => item.name === profile.domain);
  if (!domain) throw new Error('Initialize the matching installation domain before staging Internet transport');
  const key = (await client('DkimSignature', 'get')).list.find((item) => item.domainId === domain.id && item.selector === profile.dkimSelector);
  if (key) {
    if (key.stage !== 'active') throw new Error('Existing DKIM key is not active; inspect its rotation state');
    const encoded = String(key.publicKey ?? '');
    const actual = encoded.includes('BEGIN PUBLIC KEY') ? createPublicKey(encoded).export({ type: 'spki', format: 'der' }).toString('base64') : encoded;
    if (actual !== publicKey) throw new Error('Existing DKIM selector uses another key; retain the key or choose a new selector');
  } else {
    await client('DkimSignature', 'set', { create: { managed: { '@type': 'Dkim1RsaSha256', domainId: domain.id, selector: profile.dkimSelector, privateKey: { '@type': 'Text', secret: await readFile(dkimKeyFile, 'utf8') }, stage: 'active' } } });
  }
  const plan = internetOutboundPlan(profile);
  for (const [object, value] of [['MtaRoute', plan.route], ['MtaTlsStrategy', plan.tlsStrategy]]) {
    const existing = (await client(object, 'get')).list.find((item) => item.name === value.name);
    if (existing) {
      if (value['@type'] && existing['@type'] !== value['@type']) throw new Error('Existing managed route has another transport type; inspect it before replacing');
      const { name: _name, '@type': _type, ...patch } = value;
      await client(object, 'set', { update: { [existing.id]: patch } });
    } else await client(object, 'set', { create: { managed: value } });
  }
  await client('MtaStageData', 'set', { update: { singleton: plan.signing } });
  const reload = await client('Action', 'set', { create: { reload: { '@type': 'ReloadSettings' } } });
  if (Object.keys(reload.created?.reload?.warnings ?? {}).length) throw new Error('Stalwart reload warnings; inspect locally before enabling Internet delivery');
  const after = (await client('MtaOutboundStrategy', 'get', { ids: ['singleton'] })).list;
  if (JSON.stringify(before) !== JSON.stringify(after)) throw new Error('Outbound strategy changed during staging; inspect locally before proceeding');
  return { status: 'staged-not-activated', domain: profile.domain, selector: profile.dkimSelector, publicKey, dnsPublished: false, internetRouteSelected: false };
}

if (process.argv[1] && import.meta.url === pathToFileURL((await import('node:fs').then((fs) => { try { return fs.realpathSync(process.argv[1]); } catch { return process.argv[1]; } }))).href) {
  const args = process.argv.slice(2), flag = (name) => args[args.indexOf(name) + 1];
  try {
    if (args[0] !== 'stage' || !['--url', '--credentials', '--profile', '--dkim-key'].every((name) => args.includes(name))) throw new Error('Usage: stalwart-internet.mjs stage --url URL --credentials PRIVATE_JSON --profile PRIVATE_JSON --dkim-key PRIVATE_KEY');
    const profile = JSON.parse(await readFile(flag('--profile'), 'utf8'));
    console.log(JSON.stringify(await stageStalwartInternet({ url: flag('--url'), credentialFile: flag('--credentials'), profile, dkimKeyFile: flag('--dkim-key') })));
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
