// SPDX-License-Identifier: Apache-2.0
import { connect, createServer, isIP } from 'node:net';
import { resolveMx, resolve4 } from 'node:dns/promises';
import { randomBytes } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const providers = ['gmail.com', 'outlook.com', 'yahoo.com'];
const controls = [['smtp.gmail.com', 587], ['smtp.office365.com', 587]];

/** Read the server greeting only: no EHLO, sender, recipient or message. */
export function readBanner({ host, port, timeout = 8000 }) {
  return new Promise((accept) => {
    let text = '', settled = false;
    const socket = connect({ host, port, family: 4 });
    const finish = (result) => { if (settled) return; settled = true; clearTimeout(timer); socket.destroy(); accept(result); };
    // A total deadline, not an idle timeout: a slow peer cannot extend the probe.
    const timer = setTimeout(() => finish({ ok: false, reason: 'timeout' }), timeout);
    socket.on('data', (chunk) => {
      text += chunk.toString('latin1');
      if (text.includes('\n')) finish({ ok: /^220[ -]/.test(text), banner: text.split(/\r?\n/)[0].slice(0, 120) });
      else if (text.length > 1024) finish({ ok: false, reason: 'not-smtp' });
    });
    socket.once('error', (error) => finish({ ok: false, reason: error.code ?? 'error' }));
    socket.once('close', () => finish({ ok: false, reason: 'closed' }));
  });
}

async function providerAddress(domain) {
  const [mx] = (await resolveMx(domain)).sort((a, b) => a.priority - b.priority);
  return (await resolve4(mx.exchange))[0];
}

/** open: direct delivery is possible. filtered: ordinary SMTP submission works
 * but port 25 does not. unknown: nothing answered, so no filtering is inferred.
 * This says nothing about INCOMING port 25, which needs an external observer. */
export async function probeOutbound({ banner = readBanner, address = providerAddress } = {}) {
  const results = await Promise.all(providers.map(async (name) => {
    try { return { name, ...await banner({ host: await address(name), port: 25 }) }; }
    catch (error) { return { name, ok: false, reason: error.code ?? 'dns' }; }
  }));
  if (results.some((item) => item.ok)) return { status: 'open', results };
  const reachable = (await Promise.all(controls.map(([host, port]) => banner({ host, port })))).some((item) => item.ok);
  // A DNS failure is not evidence of filtering: require a real port 25 attempt.
  const attempted = results.some((item) => ['timeout', 'ECONNREFUSED', 'EHOSTUNREACH', 'ENETUNREACH', 'ECONNRESET', 'EACCES', 'EPERM'].includes(item.reason));
  return { status: reachable && attempted ? 'filtered' : 'unknown', results };
}

/** Temporary listener for checking router forwarding before installation. The
 * one-time code proves that this machine answered, not a modem or ISP device. */
export async function listenForCheck({ bind, port = 25, seconds = 300, code = randomBytes(8).toString('hex') }) {
  if (isIP(bind) !== 4) throw new Error('Provide the IPv4 address of this server with --bind');
  const server = createServer((socket) => { socket.on('error', () => {}); socket.setTimeout(5000, () => socket.destroy()); socket.end(`220 pgmailcryp-check ${code}\r\n`); });
  server.maxConnections = 16;
  await new Promise((accept, reject) => { server.once('error', reject); server.listen(port, bind, accept); });
  const timer = setTimeout(() => server.close(), seconds * 1000);
  server.once('close', () => clearTimeout(timer));
  return { code, port: server.address().port, close: () => new Promise((accept) => server.close(accept)) };
}

/** Run from ANOTHER network. From home, NAT loopback can give a false success. */
export async function probeInbound({ address, port = 25, code, banner = readBanner }) {
  if (isIP(address) !== 4) throw new Error('Provide the public IPv4 address with --address');
  if (!/^[a-f0-9]{16}$/.test(code ?? '')) throw new Error('Provide the 16-character code displayed by the listen command');
  const result = await banner({ host: address, port });
  if (!result.ok) return { status: 'unreachable', reason: result.reason ?? 'unexpected-greeting' };
  return { status: result.banner === `220 pgmailcryp-check ${code}` ? 'open' : 'another-server-answered' };
}

if (process.argv[1] && import.meta.url === pathToFileURL((await import('node:fs').then((fs) => { try { return fs.realpathSync(process.argv[1]); } catch { return process.argv[1]; } }))).href) {
  const args = process.argv.slice(2);
  const flag = (name) => { const index = args.indexOf(name); return index < 0 ? undefined : args[index + 1]; };
  try {
    if (args[0] === 'outbound') {
      const result = await probeOutbound(); console.log(JSON.stringify(result, null, 2));
      if (result.status !== 'open') process.exitCode = 1;
    } else if (args[0] === 'listen') {
      const { code } = await listenForCheck({ bind: flag('--bind') });
      console.log(`Temporary port 25 check active for 5 minutes (Ctrl+C to stop). From ANOTHER network, run:\nnode infra/server/smtp-probe.mjs inbound --address PUBLIC_IPV4 --code ${code}`);
    } else if (args[0] === 'inbound') {
      const result = await probeInbound({ address: flag('--address'), code: flag('--code') }); console.log(JSON.stringify(result));
      if (result.status !== 'open') process.exitCode = 1;
    } else throw new Error('Usage: smtp-probe.mjs outbound | listen --bind SERVER_IPV4 | inbound --address PUBLIC_IPV4 --code CODE');
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
