// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from 'node:child_process';
import { mkdir, readFile, writeFile, chmod, access, mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { validateCertificate } from '../../apps/server/src/tls.mjs';

export async function prepareTls({ directory, mode, origin, certFile, keyFile, renew = false }) {
  if (!mode) return undefined;
  if (!['local', 'provided'].includes(mode)) throw new Error('Unsupported TLS mode');
  if (renew && mode !== 'local') throw new Error('Only local test certificates can be generated automatically');
  if ((certFile && !keyFile) || (keyFile && !certFile)) throw new Error('Provide both TLS certificate and key');
  const folder = join(directory, 'tls');
  const certPath = join(folder, 'server.crt'), keyPath = join(folder, 'server.key');
  let cert, key;
  if (certFile && keyFile) { cert = await readFile(certFile); key = await readFile(keyFile); }
  else {
    const certExists = await access(certPath).then(() => true, (error) => { if (error.code === 'ENOENT') return false; throw error; });
    const keyExists = await access(keyPath).then(() => true, (error) => { if (error.code === 'ENOENT') return false; throw error; });
    if (certExists !== keyExists) throw new Error('Incomplete TLS files; restore the certificate/key pair');
    if (certExists && !renew) { cert = await readFile(certPath); key = await readFile(keyPath); }
    else {
      if (mode !== 'local' || new URL(origin).hostname !== 'localhost') throw new Error('Provide a TLS certificate and key for this hostname');
      const temporary = await mkdtemp(join(tmpdir(), 'pgmailcryp-tls-'));
      try {
        execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-sha256', '-days', '30', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1', '-addext', 'basicConstraints=critical,CA:FALSE', '-addext', 'extendedKeyUsage=serverAuth', '-keyout', join(temporary, 'key'), '-out', join(temporary, 'cert')], { stdio: 'ignore' });
        cert = await readFile(join(temporary, 'cert')); key = await readFile(join(temporary, 'key'));
      } finally { await rm(temporary, { recursive: true, force: true }); }
    }
  }
  const checked = validateCertificate(cert, key, origin);
  await mkdir(folder, { recursive: true, mode: 0o700 }); await chmod(folder, 0o700);
  await writeFile(certPath, cert, { mode: 0o600 }); await chmod(certPath, 0o600);
  await writeFile(keyPath, key, { mode: 0o600 }); await chmod(keyPath, 0o600);
  return { mode, fingerprint: checked.fingerprint, expires: checked.expires };
}
