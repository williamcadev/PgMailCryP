// SPDX-License-Identifier: Apache-2.0
/**
 * Public key directory (WKD, advanced method) for external correspondents.
 *
 * The application writes static files (public keys only) under STATE/wkd;
 * this listener serves them read-only at https://openpgpkey.<domain>. It
 * shares nothing with the webmail: no application route, no cookie, no proxy.
 * Tor or VPN web access stays private; this port carries only public keys.
 *
 *   node infra/server/wkd.mjs enable --state STATE --cert FULLCHAIN --key PRIVKEY
 *   node infra/server/wkd.mjs renew-certificate --state STATE --cert FULLCHAIN --key PRIVKEY
 *   node infra/server/wkd.mjs disable --state STATE
 *   node infra/server/wkd.mjs check --domain DOMAIN [--address 203.0.113.5]
 *   node infra/server/wkd.mjs serve   (inside the wkd container)
 */
import { createServer } from 'node:https';
import { request } from 'node:https';
import { X509Certificate } from 'node:crypto';
import { chmod, copyFile, lstat, mkdir, readFile, readlink, rename, rm, symlink, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { realpathSync } from 'node:fs';

export const WKD_PORT = 4443;
const MAX_FILE = 64 * 1024;

export const wkdHost = (domain) => `openpgpkey.${String(domain).toLowerCase()}`;

/** True when the certificate is currently valid for openpgpkey.<domain>. */
export function certificateCovers(pem, host, now = Date.now()) {
  const cert = new X509Certificate(pem);
  if (Date.parse(cert.validTo) <= now || Date.parse(cert.validFrom) > now) return false;
  return cert.checkHost(host) !== undefined; // returns the matching name (possibly a wildcard)
}

/** Only these paths exist; everything else is 404 without touching the disk. */
export function wkdPath(url, domain) {
  let path;
  try { path = new URL(url, 'https://x').pathname; } catch { return null; }
  const base = `/.well-known/openpgpkey/${domain}/`;
  if (!path.startsWith(base)) return null;
  const rest = path.slice(base.length);
  if (rest === 'policy') return `.well-known/openpgpkey/${domain}/policy`;
  const match = /^hu\/([ybndrfg8ejkmcpqxot1uwisza345h769]{32})$/.exec(rest);
  return match ? `.well-known/openpgpkey/${domain}/hu/${match[1]}` : null;
}

/** Atomically replace the served tree with `files` (relative path → bytes). */
export async function publishTree(root, files) {
  await mkdir(root, { recursive: true, mode: 0o755 });
  const name = `tree-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
  const tree = join(root, name);
  for (const [path, bytes] of files) {
    if (path.includes('..') || path.startsWith('/')) throw new Error('Invalid WKD path');
    await mkdir(join(tree, path, '..'), { recursive: true, mode: 0o755 });
    await writeFile(join(tree, path), bytes, { mode: 0o644 });
  }
  const previous = await readlink(join(root, 'current')).catch(() => null);
  const link = join(root, `.current-${name}`);
  await symlink(name, link);
  await rename(link, join(root, 'current'));
  if (previous && previous !== name) await rm(join(root, previous), { recursive: true, force: true });
}

export function wkdServer({ root, domain, cert, key }) {
  return createServer({ cert, key, minVersion: 'TLSv1.2' }, async (req, res) => {
    const headers = { 'access-control-allow-origin': '*', 'x-content-type-options': 'nosniff', 'cache-control': 'public, max-age=3600', 'content-security-policy': "default-src 'none'" };
    const path = req.method === 'GET' || req.method === 'HEAD' ? wkdPath(req.url ?? '/', domain) : null;
    if (!path) { res.writeHead(req.method === 'GET' || req.method === 'HEAD' ? 404 : 405, headers).end(); return; }
    try {
      const file = join(root, 'current', path);
      const info = await lstat(file);
      if (!info.isFile() || info.size > MAX_FILE) throw new Error('not a key');
      const body = await readFile(file);
      res.writeHead(200, { ...headers, 'content-type': 'application/octet-stream', 'content-length': body.byteLength });
      res.end(req.method === 'HEAD' ? undefined : body);
    } catch { res.writeHead(404, headers).end(); }
  });
}

async function installation(state) {
  return JSON.parse(await readFile(join(state, 'installation.json'), 'utf8'));
}
async function writeInstallation(state, data) {
  const path = join(state, 'installation.json');
  await writeFile(`${path}.wkd`, JSON.stringify(data, null, 2), { mode: 0o600 });
  await rename(`${path}.wkd`, path);
}

/** Copy a certificate covering openpgpkey.<domain> where the listener reads it. */
export async function installCertificate(state, certFile, keyFile, { required = true } = {}) {
  const meta = await installation(state);
  const host = wkdHost(meta.domain);
  const pem = await readFile(certFile, 'utf8');
  if (!certificateCovers(pem, host)) {
    if (required) throw new Error(`The certificate does not cover ${host}; add it to the certificate first`);
    return false;
  }
  const folder = join(state, 'wkd-tls');
  await mkdir(folder, { recursive: true, mode: 0o700 });
  for (const [from, to] of [[certFile, 'fullchain.pem'], [keyFile, 'privkey.pem']]) {
    await copyFile(from, join(folder, `${to}.next`));
    await chmod(join(folder, `${to}.next`), 0o600);
    await rename(join(folder, `${to}.next`), join(folder, to));
  }
  return true;
}

/** Fetch the policy file through public DNS and the real port 443. */
export function checkWkd(domain, { address, timeout = 10_000 } = {}) {
  const host = wkdHost(domain);
  return new Promise((accept) => {
    const req = request({ host: address ?? host, servername: host, port: 443, path: `/.well-known/openpgpkey/${domain}/policy`, method: 'GET', headers: { host }, timeout }, (res) => {
      res.resume();
      accept({ ok: res.statusCode === 200, status: res.statusCode, host });
    });
    req.on('timeout', () => { req.destroy(); accept({ ok: false, error: 'timeout', host }); });
    req.on('error', (error) => accept({ ok: false, error: error.code ?? error.message, host }));
    req.end();
  });
}

const main = (() => { try { return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href; } catch { return false; } })();
if (main) {
  const [command, ...rest] = process.argv.slice(2);
  const args = Object.fromEntries(rest.reduce((pairs, value, i, all) => { if (value.startsWith('--')) pairs.push([value.slice(2), all[i + 1]]); return pairs; }, []));
  const state = args.state ? resolve(args.state) : undefined;
  if (command === 'serve') {
    const root = process.env.WKD_ROOT ?? '/wkd', tls = process.env.WKD_TLS ?? '/tls';
    const domain = String(process.env.WKD_DOMAIN ?? '').toLowerCase();
    if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(domain)) throw new Error('WKD_DOMAIN is required');
    let server;
    const load = async () => ({ cert: await readFile(join(tls, 'fullchain.pem')), key: await readFile(join(tls, 'privkey.pem')) });
    server = wkdServer({ root, domain, ...(await load()) });
    // Pick up a renewed certificate without a restart.
    setInterval(async () => { try { server.setSecureContext(await load()); } catch { /* keep the current one */ } }, 6 * 3600_000).unref();
    server.listen(WKD_PORT, '0.0.0.0', () => console.log(`WKD ready for ${wkdHost(domain)}`));
    for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => server.close(() => process.exit(0)));
  } else if (command === 'enable') {
    if (!state || !args.cert || !args.key) throw new Error('Usage: wkd.mjs enable --state STATE --cert FULLCHAIN --key PRIVKEY');
    await installCertificate(state, args.cert, args.key);
    const meta = await installation(state);
    await writeInstallation(state, { ...meta, wkd: { enabled: true, host: wkdHost(meta.domain) } });
    const ip = meta.smtpTunnel?.publicIPv4 ?? meta.smtpTransport?.bindIPv4 ?? '<public IPv4>';
    console.log(`WKD enabled for ${wkdHost(meta.domain)}.
1. Re-run the installer (same --domain --port --state) to add the listener.
2. DNS only: ${wkdHost(meta.domain)} A ${ip}${meta.smtpTransport?.mode === 'direct' ? ' (your public address; forward TCP 443 to this server)' : ''}.
${meta.smtpTunnel ? `3. On the VPS: add "wkd": true to /etc/pgmailcryp/smtp-tunnel.json, then sudo systemctl restart pgmailcryp-smtp-edge (it forwards 443 to the key directory only).
` : ''}Check: node infra/server/wkd.mjs check --domain ${meta.domain}`);
  } else if (command === 'disable') {
    if (!state) throw new Error('Usage: wkd.mjs disable --state STATE');
    const { wkd: _wkd, ...meta } = await installation(state);
    await writeInstallation(state, meta);
    console.log('WKD disabled. Re-run the installer to remove the listener.');
  } else if (command === 'renew-certificate') {
    if (!state || !args.cert || !args.key) throw new Error('Usage: wkd.mjs renew-certificate --state STATE --cert FULLCHAIN --key PRIVKEY');
    const meta = await installation(state);
    if (!meta.wkd?.enabled) { console.log('WKD not enabled: nothing to renew'); process.exit(0); }
    console.log(await installCertificate(state, args.cert, args.key, { required: false }) ? 'WKD certificate updated' : 'This certificate does not cover the WKD host; unchanged');
  } else if (command === 'check') {
    if (!args.domain) throw new Error('Usage: wkd.mjs check --domain DOMAIN');
    const result = await checkWkd(args.domain.toLowerCase(), { address: args.address });
    console.log(JSON.stringify(result));
    process.exit(result.ok ? 0 : 1);
  } else {
    console.error('Usage: wkd.mjs enable|disable|renew-certificate|check|serve');
    process.exit(2);
  }
}
