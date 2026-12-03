// SPDX-License-Identifier: Apache-2.0
import { X509Certificate, createPrivateKey } from 'node:crypto';
import { isIP } from 'node:net';
import { createSecureContext } from 'node:tls';
import { readFile, lstat } from 'node:fs/promises';
import { join } from 'node:path';

export function validateCertificate(cert, key, origin, now = Date.now()) {
  const url = new URL(origin);
  if (url.protocol !== 'https:' || url.username || url.password || url.pathname !== '/' || url.search || url.hash) throw new Error('HTTPS origin must contain only scheme, host and optional port');
  const certificate = new X509Certificate(cert);
  const hostname = url.hostname.replace(/^\[|\]$/g, '');
  if (!(isIP(hostname) ? certificate.checkIP(hostname) : certificate.checkHost(hostname, { subject: 'never' }))) throw new Error('TLS certificate does not cover the HTTPS hostname');
  if (now < Date.parse(certificate.validFrom) || now >= Date.parse(certificate.validTo)) throw new Error('TLS certificate is not currently valid');
  if (!certificate.checkPrivateKey(createPrivateKey(key))) throw new Error('TLS certificate and private key do not match');
  const options = { cert, key, minVersion: 'TLSv1.2' };
  createSecureContext(options);
  return { options, fingerprint: certificate.fingerprint256, expires: certificate.validTo };
}

export async function loadTls(directory, installation) {
  if (!installation.tls) {
    if (new URL(installation.origin).protocol !== 'http:') throw new Error('HTTPS origin requires TLS configuration');
    return undefined;
  }
  if (!['local', 'provided'].includes(installation.tls.mode)) throw new Error('Unsupported TLS mode');
  const keyPath = join(directory, 'tls', 'server.key');
  const info = await lstat(keyPath);
  if (!info.isFile() || (info.mode & 0o077)) throw new Error('TLS key must be a private regular file (chmod 600)');
  return validateCertificate(await readFile(join(directory, 'tls', 'server.crt')), await readFile(keyPath), installation.origin);
}
