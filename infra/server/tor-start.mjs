// SPDX-License-Identifier: Apache-2.0
// Tor makes an onion service public when it finds no authorized client. Refuse
// to start in that case, including after a manual restore or file deletion.
import { spawn } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const folder = '/var/lib/pgmailcryp-tor/service/authorized_clients';
let names = [];
try { names = readdirSync(folder).filter((name) => name.endsWith('.auth')); } catch { /* refused below */ }
if (!names.length || !names.every((name) => /^descriptor:x25519:[A-Z2-7]{52}$/.test(readFileSync(join(folder, name), 'utf8').trim()))) {
  console.error('Tor client authorization is missing or invalid; onion service not started');
  process.exit(1);
}
const child = spawn('tor', ['--defaults-torrc', '/dev/null', '-f', '/etc/pgmailcryp/torrc'], { stdio: 'inherit' });
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => child.kill(signal));
child.once('error', () => { console.error('Tor could not start'); process.exit(1); });
child.once('exit', (code) => process.exit(code ?? 1));
