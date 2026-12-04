// SPDX-License-Identifier: Apache-2.0
import { isIP } from 'node:net';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { readFile, writeFile, lstat, mkdir } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { spawn } from 'node:child_process';
import { webAccessPolicy } from '../../apps/server/src/web-access.mjs';

const device = 'pgsmtp0', table = 51825;
/** Public-key directory listener inside the origin namespace. */
export const WKD_PORT = 4443;
function privateIPv4(value) {
  if (isIP(value) !== 4) throw new Error('SMTP tunnel requires private IPv4 peer addresses');
  webAccessPolicy({ mode: 'vpn-only', cidrs: [`${value}/32`] }, true);
  return value;
}
export function validateSmtpTunnel(input) {
  if (!input || input.version !== 1 || !['edge', 'origin'].includes(input.role)) throw new Error('Invalid SMTP tunnel profile');
  const edgeAddress = privateIPv4(input.edgeAddress), originAddress = privateIPv4(input.originAddress);
  if (edgeAddress === originAddress) throw new Error('SMTP tunnel peers must have distinct addresses');
  if (isIP(input.publicIPv4) !== 4) throw new Error('SMTP tunnel requires the edge public IPv4');
  const [a, b] = input.publicIPv4.split('.').map(Number);
  if ([0, 10, 127].includes(a) || a >= 224 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127)) throw new Error('SMTP edge must have a public IPv4');
  if (!Number.isInteger(input.port) || input.port < 1024 || input.port > 65535) throw new Error('Invalid WireGuard UDP port');
  if (typeof input.peerPublicKey !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(input.peerPublicKey) || Buffer.from(input.peerPublicKey, 'base64').toString('base64') !== input.peerPublicKey || Buffer.from(input.peerPublicKey, 'base64').equals(Buffer.alloc(32))) throw new Error('Invalid WireGuard peer public key');
  if (input.role === 'edge' && (typeof input.publicInterface !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$/.test(input.publicInterface) || ['lo', device].includes(input.publicInterface))) throw new Error('Invalid edge public interface');
  if ('privateKey' in input || 'privateKeyFile' in input || 'webAccess' in input) throw new Error('Keep tunnel private keys separate; SMTP does not expose webmail');
  if (input.wkd !== undefined && typeof input.wkd !== 'boolean') throw new Error('Invalid WKD flag');
  // wkd: also forward TCP 443 to the origin's public-key directory listener
  // (port 4443, static public keys only). Never the webmail.
  return { version: 1, role: input.role, edgeAddress, originAddress, publicIPv4: input.publicIPv4, port: input.port, peerPublicKey: input.peerPublicKey, ...(input.role === 'edge' ? { publicInterface: input.publicInterface } : {}), ...(input.wkd ? { wkd: true } : {}) };
}

/** This namespace forwards SMTP packets only; it never terminates SMTP/TLS. */
export function smtpTunnelPlan(input) {
  const p = validateSmtpTunnel(input), edge = p.role === 'edge';
  const address = edge ? p.edgeAddress : p.originAddress;
  const wkdNat = p.wkd ? `\n    iifname "${p.publicInterface}" ip daddr ${p.publicIPv4} tcp dport 443 dnat to ${p.originAddress}:${WKD_PORT}` : '';
  const wkdForward = p.wkd ? `\n    iifname "${p.publicInterface}" oifname "${device}" ip daddr ${p.originAddress} tcp dport ${WKD_PORT} ct status dnat accept` : '';
  const wkdInput = p.wkd ? `\n    iifname "${device}" tcp dport ${WKD_PORT} accept` : '';
  const nft = edge ? `table ip pgmailcryp_smtp_nat {
  chain incoming { type nat hook prerouting priority dstnat; policy accept;
    iifname "${p.publicInterface}" ip daddr ${p.publicIPv4} tcp dport 25 dnat to ${p.originAddress}:25${wkdNat}
  }
  chain outgoing { type nat hook postrouting priority srcnat; policy accept;
    oifname "${p.publicInterface}" ip saddr ${p.originAddress} tcp dport 25 snat to ${p.publicIPv4}
  }
}
table inet pgmailcryp_smtp {
  chain input { type filter hook input priority filter; policy accept;
    iifname "${device}" drop
  }
  chain forward { type filter hook forward priority filter; policy accept;
    ct state established,related accept
    iifname "${p.publicInterface}" oifname "${device}" ip daddr ${p.originAddress} tcp dport 25 ct status dnat accept${wkdForward}
    iifname "${device}" oifname "${p.publicInterface}" ip saddr ${p.originAddress} tcp dport 25 accept
    iifname "${device}" drop
    oifname "${device}" drop
  }
}
` : `table inet pgmailcryp_smtp {
  chain input { type filter hook input priority filter; policy accept;
    iifname "${device}" ct state established,related accept
    iifname "${device}" tcp dport 25 accept${wkdInput}
    iifname "${device}" drop
  }
  chain output { type filter hook output priority filter; policy accept;
    tcp dport 25 oifname != "${device}" oifname != "lo" reject
    ip saddr ${p.originAddress} oifname != "${device}" oifname != "lo" reject
    oifname "${device}" tcp dport 25 accept
    oifname "${device}" ct state established,related accept
    oifname "${device}" drop
  }
}
`;
  return { version: 1, role: p.role, device, address, table, allowedIPs: edge ? `${p.originAddress}/32` : '0.0.0.0/0', ...(edge ? {} : { endpoint: `${p.publicIPv4}:${p.port}`, persistentKeepalive: 25 }), nft,
    // Never install a system-wide default route. The SMTP namespace gets its
    // own source/destination-port policies; an unreachable fallback survives
    // device loss so Linux cannot silently fall back to the residential WAN.
    routes: edge ? [
      ['-4', 'route', 'replace', 'unreachable', `${p.originAddress}/32`, 'metric', '32767'],
      ['-4', 'route', 'replace', `${p.originAddress}/32`, 'dev', device, 'metric', '10'],
    ] : [
      ['-4', 'route', 'replace', 'unreachable', 'default', 'table', `${table}`, 'metric', '32767'],
      ['-4', 'route', 'replace', 'default', 'dev', device, 'src', p.originAddress, 'table', `${table}`, 'metric', '10'],
    ],
    rules: edge ? [] : [
      { priority: 11825, from: p.originAddress, table },
      { priority: 11826, ipproto: 'tcp', dport: 25, table },
    ],
    requiredSysctls: { 'net.ipv4.conf.all.rp_filter': '0', 'net.ipv4.conf.default.rp_filter': '0', ...(edge ? { 'net.ipv4.ip_forward': '1' } : {}) },
  };
}

async function privateFile(path) {
  const info = await lstat(path);
  if (!info.isFile() || (info.mode & 0o077) || (info.uid !== process.getuid() && process.getuid() !== 0)) throw new Error('Use a private regular file owned by the current user (chmod 600)');
  return readFile(path, 'utf8');
}
/** Generate on each host, not on an external email service. Return public data. */
export async function tunnelPublicKey(keyFile) {
  keyFile = resolve(keyFile);
  await mkdir(dirname(keyFile), { recursive: true, mode: 0o700 });
  try {
    await privateFile(keyFile);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    const { privateKey } = generateKeyPairSync('x25519');
    const raw = Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url').toString('base64');
    try { await writeFile(keyFile, `${raw}\n`, { flag: 'wx', mode: 0o600 }); } catch (error) { if (error.code !== 'EEXIST') throw error; }
  }
  const raw = (await privateFile(keyFile)).trim();
  if (!/^[A-Za-z0-9+/]{43}=$/.test(raw) || Buffer.from(raw, 'base64').length !== 32) throw new Error('Invalid WireGuard private key file');
  // Use the native WireGuard implementation for exactly the public key it uses.
  return (await command('wg', ['pubkey'], `${raw}\n`)).trim();
}
function command(name, args, input) {
  return new Promise((accept, reject) => {
    const child = spawn(name, args, { stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.once('error', reject);
    child.once('close', (code) => code === 0 ? accept(stdout) : reject(new Error(`${name} failed (${code}): ${stderr.trim()}`)));
    child.stdin.on('error', () => {}); child.stdin.end(input);
  });
}
async function installFirewall(plan) {
  let prefix = '';
  const existing = JSON.parse(await command('nft', ['-j', 'list', 'tables'])).nftables;
  for (const [family, name] of [['ip', 'pgmailcryp_smtp_nat'], ['inet', 'pgmailcryp_smtp']]) {
    if (existing.some((entry) => entry.table?.family === family && entry.table.name === name)) prefix += `delete table ${family} ${name}\n`;
  }
  // Replacement is a single nft transaction. Do not flush unrelated firewalls.
  await command('nft', ['-f', '-'], prefix + plan.nft);
}

export async function readSmtpTunnelProfile(path) {
  return validateSmtpTunnel(JSON.parse(await privateFile(path)));
}

function sameRule(existing, rule) {
  return Number(existing.table) === rule.table
    && (rule.from ? existing.src === rule.from : ['tcp', '6', 'ipproto-6'].includes(String(existing.ipproto)) && Number(existing.dport) === 25 && existing.src === 'all')
    && !Object.keys(existing).some((key) => !['priority', 'src', 'table', 'ipproto', 'dport', 'protocol'].includes(key))
    && (!rule.from || existing.ipproto === undefined && existing.dport === undefined);
}

/** Kernel state, not a stale status file, is the health-check authority. */
export async function smtpTunnelRuntimeFingerprint(input) {
  const p = validateSmtpTunnel(input), plan = smtpTunnelPlan(p);
  const links = JSON.parse(await command('ip', ['-j', 'link', 'show', 'dev', device]));
  if (links.length !== 1 || !links[0].flags.includes('UP')) throw new Error('SMTP interface is down');
  const peers = (await command('wg', ['show', device, 'peers'])).trim().split(/\s+/);
  if (peers.length !== 1 || peers[0] !== p.peerPublicKey) throw new Error('SMTP peer does not match');
  const allowed = (await command('wg', ['show', device, 'allowed-ips'])).trim().split(/\s+/);
  if (allowed.length !== 2 || allowed[0] !== p.peerPublicKey || allowed[1] !== plan.allowedIPs) throw new Error('SMTP peer routing does not match');
  const addresses = JSON.parse(await command('ip', ['-j', '-4', 'address', 'show', 'dev', device]));
  if (!addresses[0]?.addr_info.some((address) => address.local === plan.address && address.prefixlen === 32)) throw new Error('SMTP address does not match');
  const allRules = JSON.parse(await command('ip', ['-j', '-4', 'rule', 'show']));
  const rules = allRules.filter((rule) => plan.rules.some((wanted) => wanted.priority === rule.priority));
  for (const wanted of plan.rules) if (rules.filter((rule) => rule.priority === wanted.priority).length !== 1 || !rules.some((rule) => rule.priority === wanted.priority && sameRule(rule, wanted))) throw new Error('SMTP routing policy does not match');
  const routes = JSON.parse(await command('ip', ['-j', '-4', 'route', 'show', 'table', p.role === 'origin' ? String(table) : 'main'])).filter((route) => p.role === 'origin' ? route.dst === 'default' : [p.originAddress, `${p.originAddress}/32`].includes(route.dst));
  if (!routes.some((route) => route.dev === device && Number(route.metric) === 10 && !route.flags?.includes('linkdown')) || !routes.some((route) => route.type === 'unreachable' && Number(route.metric) === 32767)) throw new Error('SMTP routes are incomplete');
  const firewall = JSON.parse(await command('nft', ['-j', 'list', 'table', 'inet', 'pgmailcryp_smtp'])).nftables.filter((entry) => !entry.metainfo);
  // Kernel handles change when our own table is reinstalled. Counters and all
  // rule expressions are retained so meaningful drift invalidates readiness.
  const scrub = (value) => Array.isArray(value) ? value.map(scrub) : value && typeof value === 'object' ? Object.fromEntries(Object.entries(value).filter(([key]) => key !== 'handle').map(([key, item]) => [key, scrub(item)])) : value;
  return createHash('sha256').update(JSON.stringify(scrub({ firewall, routes, rules }))).digest('hex');
}

/** Apply only on a dedicated edge or inside the application's own netns. */
export async function applySmtpTunnel(input, keyFile, { applicationNamespace = false } = {}) {
  const p = validateSmtpTunnel(input), plan = smtpTunnelPlan(p);
  if (process.platform !== 'linux' || process.getuid() !== 0) throw new Error('SMTP routing requires Linux root in the intended network namespace');
  if (p.role === 'origin' && !applicationNamespace) throw new Error('Origin must run inside the application network namespace (--application-namespace)');
  keyFile = resolve(keyFile);
  await tunnelPublicKey(keyFile);
  for (const [key, expected] of Object.entries(plan.requiredSysctls)) {
    const actual = (await readFile(`/proc/sys/${key.replaceAll('.', '/')}`, 'utf8')).trim();
    if (actual !== expected) throw new Error(`Configure ${key}=${expected} in this namespace before starting SMTP routing`);
  }
  if (p.role === 'edge') {
    const interfaces = JSON.parse(await command('ip', ['-j', '-4', 'addr', 'show', 'dev', p.publicInterface]));
    if (!interfaces.some((iface) => iface.addr_info.some((address) => address.local === p.publicIPv4))) throw new Error('Edge public IPv4 is not assigned to the selected interface');
  }
  // Check reserved policy priorities before changing any active configuration.
  const existingRules = JSON.parse(await command('ip', ['-j', '-4', 'rule', 'show']));
  for (const rule of plan.rules) {
    for (const existing of existingRules.filter((item) => item.priority === rule.priority)) {
      if (!sameRule(existing, rule)) throw new Error('SMTP policy priority is already occupied; existing rules retained');
    }
  }
  if (p.role === 'origin') await installFirewall(plan); // Kill switch first.
  const links = JSON.parse(await command('ip', ['-j', 'link', 'show']));
  if (!links.some((link) => link.ifname === device)) await command('ip', ['link', 'add', device, 'type', 'wireguard']);
  await command('wg', ['show', device, 'public-key']); // Reject a name collision.
  const peers = (await command('wg', ['show', device, 'peers'])).trim().split(/\s+/).filter(Boolean);
  if (peers.some((peer) => peer !== p.peerPublicKey)) throw new Error('SMTP interface contains an unexpected peer; refusing to replace it');
  const wgArgs = ['set', device, 'private-key', keyFile, 'listen-port', `${p.port}`, 'peer', p.peerPublicKey, 'allowed-ips', plan.allowedIPs];
  if (plan.endpoint) wgArgs.push('endpoint', plan.endpoint, 'persistent-keepalive', '25');
  await command('wg', wgArgs);
  await command('ip', ['address', 'replace', `${plan.address}/32`, 'dev', device]);
  await command('ip', ['link', 'set', device, 'mtu', '1380', 'up']);
  for (const args of plan.routes) await command('ip', args);
  for (const rule of plan.rules) {
    if (existingRules.some((item) => item.priority === rule.priority)) continue;
    await command('ip', ['-4', 'rule', 'add', 'pref', `${rule.priority}`, ...(rule.from ? ['from', `${rule.from}/32`] : ['ipproto', '6', 'dport', '25']), 'table', `${rule.table}`]);
  }
  if (p.role === 'edge') await installFirewall(plan); // Expose only after routing.
  return { status: 'configured-not-internet-verified', role: p.role, device };
}

if (process.argv[1] && import.meta.url === pathToFileURL((await import('node:fs').then((fs) => { try { return fs.realpathSync(process.argv[1]); } catch { return process.argv[1]; } }))).href) {
  const args = process.argv.slice(2);
  const flag = (name) => { const index = args.indexOf(name); if (index < 0 || !args[index + 1] || args[index + 1].startsWith('--')) throw new Error(`Missing ${name}`); return args[index + 1]; };
  try {
    if (args[0] === 'keygen') console.log(await tunnelPublicKey(flag('--key-file')));
    else if (['plan', 'up'].includes(args[0])) {
      const profile = JSON.parse(await privateFile(flag('--profile')));
      console.log(JSON.stringify(args[0] === 'plan' ? smtpTunnelPlan(profile) : await applySmtpTunnel(profile, flag('--key-file'), { applicationNamespace: args.includes('--application-namespace') }), null, 2));
    } else throw new Error('Usage: smtp-tunnel.mjs keygen --key-file PRIVATE_PATH | plan --profile PRIVATE_JSON | up --profile PRIVATE_JSON --key-file PRIVATE_PATH [--application-namespace]');
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
