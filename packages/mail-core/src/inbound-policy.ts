// SPDX-License-Identifier: Apache-2.0
// A PgMailCryP administrator decides whether the public SMTP listener accepts
// mail that its sender did not encrypt. The default refuses it during the SMTP
// transaction (550), so the server never stores a plaintext Internet message.

export type InboundPlaintext = 'reject' | 'accept';

/** Only PgMailCryP organizations (metadata.mode) carry the policy. */
export function inboundPlaintextPolicy(metadata: string | null | undefined): InboundPlaintext | undefined {
  let value: unknown;
  try { value = metadata ? JSON.parse(metadata) : undefined; } catch { return 'reject'; }
  if (!value || typeof value !== 'object' || !('mode' in value)) return undefined;
  return (value as { inboundPlaintext?: unknown }).inboundPlaintext === 'accept' ? 'accept' : 'reject';
}

export function withInboundPlaintext(metadata: string | null | undefined, inboundPlaintext: InboundPlaintext): string {
  const value = metadata ? JSON.parse(metadata) : {};
  return JSON.stringify({ ...value, inboundPlaintext });
}

const unfold = (value: string) => value.replace(/\r?\n[ \t]+/g, ' ').trim();

/**
 * RFC 3156 PGP/MIME only: the top-level type is multipart/encrypted with the
 * application/pgp-encrypted protocol, and the body carries a version part and
 * an OpenPGP message. Inline armor inside text/plain is not accepted, because
 * the webmail reader decrypts PGP/MIME only.
 */
export function isPgpMimeMessage(headers: ReadonlyArray<readonly [string, string]>, body: string): boolean {
  const types = headers.filter(([name]) => name.trim().toLowerCase() === 'content-type');
  if (types.length !== 1) return false;
  const type = unfold(types[0][1]).toLowerCase();
  if (!/^multipart\/encrypted\s*;/.test(type)) return false;
  if (!/;\s*protocol\s*=\s*"?application\/pgp-encrypted"?\s*(?:;|$)/.test(type)) return false;
  const boundary = /;\s*boundary\s*=\s*(?:"([^"]{1,200})"|([^\s;"]{1,200}))/i.exec(unfold(types[0][1]));
  const marker = boundary?.[1] ?? boundary?.[2];
  if (!marker) return false;
  const parts = body.split(`--${marker}`);
  // preamble, version part, encrypted part, closing "--"
  if (parts.length < 4) return false;
  const [version, encrypted] = [parts[1], parts[2]];
  return /content-type:\s*application\/pgp-encrypted/i.test(version) && /version:\s*1/i.test(version)
    && /content-type:\s*application\/octet-stream/i.test(encrypted) && encrypted.includes('-----BEGIN PGP MESSAGE-----');
}
