// SPDX-License-Identifier: Apache-2.0
// Self-contained: piped to Node inside the application network namespace.
// Arguments are public (address, port, hostname, fingerprint); nothing is
// delivered because this script never sends DATA.
import { connect } from 'node:net';
import { connect as secureConnect } from 'node:tls';
import { createInterface } from 'node:readline';

async function session({ host, port, hostname, secure }) {
  const socket = connect({ host, port });
  let active = socket, input, lines = [], waiting = [], fingerprint, fail;
  const failure = new Promise((_, reject) => { fail = reject; });
  failure.catch(() => {});
  const timer = setTimeout(() => fail(new Error('SMTP check timed out')), 15_000);
  const attach = (stream) => {
    stream.on('error', fail); stream.on('close', () => fail(new Error('SMTP connection closed')));
    input = createInterface({ input: stream });
    input.on('error', fail);
    input.on('line', (line) => { const next = waiting.shift(); if (next) next(line); else lines.push(line); });
  };
  const line = () => (lines.length ? Promise.resolve(lines.shift()) : new Promise((accept) => waiting.push(accept)));
  async function response() { const all = []; for (;;) { const value = await line(); all.push(value); if (/^\d{3}( |$)/.test(value)) return { code: Number(value.slice(0, 3)), lines: all }; } }
  const command = (text) => { active.write(`${text}\r\n`); return response(); };
  async function dialogue() {
    if ((await response()).code !== 220) throw new Error('SMTP greeting is missing');
    let ehlo = await command('EHLO check.invalid');
    if (ehlo.lines.some((item) => /^250[ -]AUTH/i.test(item))) throw new Error('Public SMTP advertises authentication');
    if (!secure) return { mail: (await command('MAIL FROM:<check@external.invalid>')).code };
    if ((await command('STARTTLS')).code !== 220) throw new Error('STARTTLS is unavailable');
    input.close(); lines = [];
    active = await new Promise((accept, reject) => {
      const secured = secureConnect({ socket, servername: hostname, rejectUnauthorized: true, minVersion: 'TLSv1.2' }, () => accept(secured));
      secured.once('error', reject);
    });
    fingerprint = active.getPeerCertificate().fingerprint256;
    attach(active);
    ehlo = await command('EHLO check.invalid');
    if (ehlo.lines.some((item) => /^250[ -]AUTH/i.test(item))) throw new Error('Public SMTP advertises authentication');
    const mail = (await command('MAIL FROM:<check@external.invalid>')).code;
    return { mail, relay: mail === 250 ? (await command('RCPT TO:<foreign@external.invalid>')).code : undefined, fingerprint };
  }
  attach(socket);
  try { return await Promise.race([dialogue(), failure]); }
  finally { clearTimeout(timer); input?.close(); active.destroy(); socket.destroy(); }
}

export async function checkReceipt({ host, port = 25, hostname, fingerprint }) {
  const plain = await session({ host, port, hostname, secure: false });
  if (plain.mail < 400) throw new Error('SMTP accepts a sender without TLS');
  const tls = await session({ host, port, hostname, secure: true });
  if (tls.fingerprint !== fingerprint) throw new Error('SMTP does not present the installed certificate');
  if (tls.mail !== 250) throw new Error('SMTP refuses senders after TLS');
  if (!(tls.relay >= 500)) throw new Error('SMTP does not permanently refuse relaying');
  return { status: 'verified' };
}

if (process.argv[2] === 'check-receipt') {
  const [host, port, hostname, fingerprint] = process.argv.slice(3);
  try { console.log(JSON.stringify(await checkReceipt({ host, port: Number(port), hostname, fingerprint }))); }
  catch (error) { console.error(error.message); process.exitCode = 1; }
}
