// SPDX-License-Identifier: Apache-2.0
import { isIP } from 'node:net';
import { generateKeyPairSync, createPrivateKey, createPublicKey } from 'node:crypto';
import { mkdir, readFile, writeFile, lstat } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

function hostname(value) {
  if (typeof value !== 'string' || value.length > 253 || value !== value.toLowerCase() || !value.includes('.') || !value.split('.').every((part) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part))) throw new Error('Invalid Internet hostname');
  return value;
}
export function validateInternetProfile(input) {
  if (input.version !== 1) throw new Error('Unsupported installation profile');
  const domain = hostname(input.domain), smtpHostname = hostname(input.smtpHostname);
  const web = new URL(input.webOrigin);
  if (web.protocol !== 'https:' || web.origin !== input.webOrigin || web.username || web.password || web.pathname !== '/' || web.search || web.hash) throw new Error('Webmail requires a canonical HTTPS origin');
  for (const name of [web.hostname, smtpHostname]) if (name !== domain && !name.endsWith(`.${domain}`)) throw new Error('Service hostname must belong to this installation domain');
  if (web.hostname === smtpHostname) throw new Error('Use separate webmail and SMTP hostnames for Cloudflare');
  if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(input.dkimSelector)) throw new Error('Invalid DKIM selector');
  if (input.publicIPv4 && isIP(input.publicIPv4) !== 4) throw new Error('Invalid public IPv4');
  if (input.publicIPv4) {
    const [a, b] = input.publicIPv4.split('.').map(Number);
    if ([0, 10, 127].includes(a) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224) throw new Error('A private/NAT address cannot be the public SMTP address');
  }
  if (input.publicIPv6 && isIP(input.publicIPv6) !== 6) throw new Error('Invalid public IPv6');
  if (input.publicIPv6) {
    const prefix = parseInt(input.publicIPv6.split(':')[0], 16);
    if (!(prefix >= 0x2000 && prefix <= 0x3fff)) throw new Error('A private/link-local IPv6 cannot be the public SMTP address');
  }
  if (!['direct', 'relay'].includes(input.outbound?.mode)) throw new Error('Choose direct or relay SMTP delivery');
  let relay;
  if (input.outbound.mode === 'relay') {
    const source = input.outbound.relay;
    if (!source || !['starttls', 'implicit'].includes(source.tls) || !Number.isInteger(source.port) || source.port < 1 || source.port > 65535) throw new Error('Relay requires a port and verified TLS');
    hostname(source.host);
    if (typeof source.username !== 'string' || !source.username || /[\r\n\0]/.test(source.username) || typeof source.passwordFile !== 'string' || !source.passwordFile.startsWith('/')) throw new Error('Relay requires a username and absolute secret-file path');
    if ('password' in source || 'allowInvalidCerts' in source) throw new Error('Do not embed passwords or disable certificate verification');
    relay = { host: source.host, port: source.port, tls: source.tls, username: source.username, passwordFile: source.passwordFile };
  }
  if (input.cloudflare?.zoneId && !/^[a-f0-9]{32}$/.test(input.cloudflare.zoneId)) throw new Error('Invalid Cloudflare zone ID');
  return { version: 1, domain, webOrigin: web.origin, smtpHostname, dkimSelector: input.dkimSelector, publicIPv4: input.publicIPv4 ?? null, publicIPv6: input.publicIPv6 ?? null, outbound: { mode: input.outbound.mode, ...(relay ? { relay } : {}) }, cloudflare: { zoneId: input.cloudflare?.zoneId ?? null } };
}

/** DKIM is an installation-owned SMTP key, never a user's OpenPGP key. */
export async function ensureDkimKey(path) {
  path = resolve(path); await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  try {
    const info = await lstat(path);
    if (!info.isFile() || (info.mode & 0o077)) throw new Error('DKIM key must be a private regular file (chmod 600)');
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048, privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } });
    try { await writeFile(path, privateKey, { flag: 'wx', mode: 0o600 }); } catch (error) { if (error.code !== 'EEXIST') throw error; }
  }
  const key = createPrivateKey(await readFile(path));
  if (key.asymmetricKeyType !== 'rsa' || key.asymmetricKeyDetails.modulusLength < 2048) throw new Error('DKIM requires an RSA key of at least 2048 bits');
  return createPublicKey(key).export({ format: 'der', type: 'spki' }).toString('base64');
}

/** A reviewable plan only. Creating it never publishes DNS or opens a port. */
export function internetDnsPlan(input, publicKey) {
  const profile = validateInternetProfile(input);
  if (!/^[A-Za-z0-9+/]+=*$/.test(publicKey ?? '') || publicKey.length < 300) throw new Error('Missing DKIM public key');
  const parsed = createPublicKey({ key: Buffer.from(publicKey, 'base64'), type: 'spki', format: 'der' });
  if (parsed.asymmetricKeyType !== 'rsa' || parsed.asymmetricKeyDetails.modulusLength < 2048) throw new Error('Invalid DKIM RSA public key');
  const records = [
    { type: 'TXT', name: `${profile.dkimSelector}._domainkey.${profile.domain}`, content: `v=DKIM1; k=rsa; p=${publicKey}`, ttl: 300 },
    { type: 'TXT', name: `_dmarc.${profile.domain}`, content: 'v=DMARC1; p=none', ttl: 300 },
  ];
  if (profile.publicIPv4) records.push({ type: 'A', name: profile.smtpHostname, content: profile.publicIPv4, proxied: false, ttl: 300 });
  if (profile.publicIPv6) records.push({ type: 'AAAA', name: profile.smtpHostname, content: profile.publicIPv6, proxied: false, ttl: 300 });
  const pending = ['Verify public inbound TCP 25 through every router/NAT', 'Verify outbound SMTP reachability', 'Verify SMTP TLS certificate and relay denial', 'Publish DNS only after the prepared installation is verified'];
  if (profile.outbound.mode === 'direct') pending.push('Verify PTR and forward-confirmed reverse DNS with the address provider');
  const mechanisms = profile.outbound.mode === 'direct' ? [profile.publicIPv4 && `ip4:${profile.publicIPv4}`, profile.publicIPv6 && `ip6:${profile.publicIPv6}`].filter(Boolean) : [];
  return { version: 1, status: 'draft-not-published', domain: profile.domain, webOrigin: profile.webOrigin, records,
    mailActivation: { status: 'withheld-until-network-verification', mx: { type: 'MX', name: profile.domain, content: profile.smtpHostname, priority: 10, ttl: 300 }, spf: mechanisms.length ? { type: 'TXT', name: profile.domain, content: `v=spf1 ${mechanisms.join(' ')} -all`, ttl: 300 } : null },
    pending, ...(profile.outbound.mode === 'relay' ? { relaySpf: 'Obtain authorized SPF mechanisms from the relay; do not guess or add a second SPF record' } : {}) };
}

/** Keep local mail on the authenticated ingress and pin Internet TLS policy. */
export function internetOutboundPlan(input) {
  const profile = validateInternetProfile(input);
  const relay = profile.outbound.relay;
  return {
    route: relay ? { '@type': 'Relay', name: 'pgmailcryp-internet', host: relay.host, port: relay.port, protocol: 'smtp', implicitTls: relay.tls === 'implicit', allowInvalidCerts: false, auth: { '@type': 'Basic', username: relay.username, secret: { '@type': 'File', filePath: relay.passwordFile } } } : { '@type': 'Mx', name: 'pgmailcryp-internet', maxMxHosts: 5, maxMultihomed: 2, ipLookupStrategy: profile.publicIPv6 ? 'v4ThenV6' : 'v4Only' },
    tlsStrategy: { name: 'pgmailcryp-internet', startTls: 'require', dane: relay ? 'disable' : 'optional', mtaSts: relay ? 'disable' : 'optional', allowInvalidCerts: false },
    strategy: { route: { match: { '0': { if: `rcpt_domain == '${profile.domain}'`, then: "'pgmailcryp-ingress'" } }, else: "'pgmailcryp-internet'" }, tls: { match: { '0': { if: `rcpt_domain == '${profile.domain}'`, then: "'pgmailcryp-loopback'" } }, else: "'pgmailcryp-internet'" } },
    signing: { dkimSignDomain: { match: { '0': { if: `sender_domain == '${profile.domain}' && !is_empty(authenticated_as)`, then: 'sender_domain' } }, else: 'false' } },
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL((await import('node:fs').then((fs) => { try { return fs.realpathSync(process.argv[1]); } catch { return process.argv[1]; } }))).href) {
  const args = process.argv.slice(2), flag = (name) => args[args.indexOf(name) + 1];
  try {
    if (args[0] !== 'plan' || !args.includes('--profile') || !args.includes('--dkim-key')) throw new Error('Usage: internet-profile.mjs plan --profile PRIVATE_JSON --dkim-key PRIVATE_KEY');
    const profile = validateInternetProfile(JSON.parse(await readFile(flag('--profile'), 'utf8')));
    const publicKey = await ensureDkimKey(flag('--dkim-key'));
    console.log(JSON.stringify({ dns: internetDnsPlan(profile, publicKey), stalwart: internetOutboundPlan(profile) }, null, 2));
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
