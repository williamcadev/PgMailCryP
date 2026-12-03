// SPDX-License-Identifier: Apache-2.0
// Runs only in a disposable Tor container. Two independent Tor clients reach
// the onion service over the real network, with and without authorization.
import { spawn } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { connect } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { text } from 'node:stream/consumers';
import { setTimeout as delay } from 'node:timers/promises';

const { address, accessKey, refusedKey } = JSON.parse(await text(process.stdin));
const key = /^[A-Z2-7]{52}$/;
if (!/^[a-z2-7]{56}\.onion$/.test(address) || !key.test(accessKey) || (refusedKey !== undefined && !key.test(refusedKey))) throw new Error('Invalid Tor check input');
const root = await mkdtemp(join(tmpdir(), 'tor-check-'));
const children = [];

async function client(name, port, secret) {
  const folder = join(root, name);
  await mkdir(join(folder, 'auth'), { recursive: true, mode: 0o700 });
  if (secret) await writeFile(join(folder, 'auth', 'owner.auth_private'), `${address.slice(0, -6)}:descriptor:x25519:${secret}\n`, { mode: 0o600 });
  // ExtendedErrors tells a missing authorization from an unreachable service.
  await writeFile(join(folder, 'torrc'), `DataDirectory ${folder}/data\nSocksPort 127.0.0.1:${port} ExtendedErrors\nClientOnionAuthDir ${folder}/auth\nLog err stderr\n`, { mode: 0o600 });
  children.push(spawn('tor', ['--defaults-torrc', '/dev/null', '-f', join(folder, 'torrc')], { stdio: ['ignore', 'ignore', 'inherit'] }));
  return port;
}

/** SOCKS5 code, plus the HTTP response when the connection succeeds. */
function visit(port, path) {
  return new Promise((accept) => {
    const socket = connect(port, '127.0.0.1');
    let data = Buffer.alloc(0), step = 0, code = null;
    const done = () => { clearTimeout(timer); socket.destroy(); accept({ code, response: step === 2 ? data.toString('utf8') : '' }); };
    const timer = setTimeout(done, 90_000);
    socket.on('error', done); socket.on('close', done);
    socket.on('connect', () => socket.write(Buffer.from([5, 1, 0])));
    socket.on('data', (chunk) => {
      data = Buffer.concat([data, chunk]);
      if (step === 0 && data.length >= 2) {
        data = data.subarray(2); step = 1;
        socket.write(Buffer.concat([Buffer.from([5, 1, 0, 3, address.length]), Buffer.from(address), Buffer.from([0, 80])]));
      }
      if (step === 1 && data.length >= 2) {
        code = data[1];
        if (code !== 0) return done();
        if (data.length < 10) return;
        data = data.subarray(10); step = 2;
        socket.write(`GET ${path} HTTP/1.1\r\nHost: ${address}\r\nConnection: close\r\n\r\n`);
      }
    });
  });
}

/** A new service needs time to publish its descriptor. */
async function until(port, path, accepted, minutes) {
  const deadline = Date.now() + minutes * 60_000;
  let result;
  do {
    result = await visit(port, path);
    if (accepted(result)) return result;
    await delay(5000);
  } while (Date.now() < deadline);
  return result;
}

// A revoked key no longer decrypts the descriptor: Tor reports it as missing
// (0xF4) or bad (0xF5) client authorization.
const MISSING_CLIENT_AUTH = 0xf4, BAD_CLIENT_AUTH = 0xf5;
const refusedCode = (code) => code === MISSING_CLIENT_AUTH || code === BAD_CLIENT_AUTH;
let status = 'unreachable';
try {
  // The stranger has no key, or the revoked one.
  const owner = await client('owner', 9050, accessKey), stranger = await client('stranger', 9051, refusedKey);
  const login = await until(owner, '/login', ({ response }) => /^HTTP\/1\.1 200 /.test(response), 6);
  if (/^HTTP\/1\.1 200 /.test(login.response)) {
    const refused = await until(stranger, '/login', ({ code }) => refusedCode(code) || code === 0, 4);
    if (refusedCode(refused.code)) status = 'verified';
    else if (refused.code === 0) status = 'not-protected';
  }
} finally {
  await Promise.all(children.map((child) => new Promise((accept) => { if (child.exitCode !== null) return accept(); child.once('exit', accept); child.kill('SIGKILL'); })));
  await rm(root, { recursive: true, force: true });
}
console.log(JSON.stringify({ status }));
