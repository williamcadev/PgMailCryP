// SPDX-License-Identifier: Apache-2.0
import { eq } from 'drizzle-orm';
import type { DrizzleD1Database } from 'drizzle-orm/d1';
import * as schema from '@doota/db/schema';
import { ingressAuthorized } from '@doota/mail-core/ingress';
import { resolveRecipient } from '@doota/mail-core/resolver';
import { readRecipientKey } from '@doota/mail-core/pgp';
import { pgpAddress } from '@doota/mail-core/pgp-wire';

const MAX_HOOK_BYTES = 32 * 1024;
const reject = (temporary = false) => Response.json({ action: 'reject', response: {
  status: temporary ? 451 : 550,
  enhanced_status: temporary ? '4.3.0' : '5.1.1',
  message: temporary ? 'Recipient temporarily unavailable' : 'Recipient not available',
} }, { headers: { 'cache-control': 'no-store' } });

/** Stalwart MTA Hook v1, RCPT only. Never accepts or stores message content. */
export async function handleStalwartRecipient(request: Request, options: {
  db: DrizzleD1Database<typeof schema>; domain?: string; token?: string;
}): Promise<Response> {
  if (!options.token || !options.domain) return new Response('Recipient validation unavailable', { status: 503 });
  if (!ingressAuthorized(request, options.token)) return new Response('Unauthorized', { status: 401 });
  if (request.method !== 'POST') return new Response('Method not allowed', { status: 405, headers: { Allow: 'POST' } });
  let address: string;
  try {
    const reader = request.body?.getReader();
    if (!reader) return new Response('Missing payload', { status: 400 });
    const chunks: Uint8Array[] = []; let size = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_HOOK_BYTES) { await reader.cancel(); return new Response('Payload too large', { status: 413 }); }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size); let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
    const payload = JSON.parse(new TextDecoder().decode(bytes));
    if (payload?.context?.stage !== 'rcpt' || payload.context.protocol?.version !== 1 ||
        !Array.isArray(payload.envelope?.to) || !payload.envelope.to.length || payload.envelope.to.length > 50 || payload.message != null) {
      return new Response('Invalid recipient hook payload', { status: 400 });
    }
    // The last envelope entry is the current RCPT command, not the first one.
    const current = payload.envelope.to.at(-1)?.address;
    if (typeof current !== 'string') return new Response('Missing recipient', { status: 400 });
    address = pgpAddress(current);
  } catch { return new Response('Invalid recipient hook payload', { status: 400 }); }
  if (address.split('@')[1] !== options.domain) return reject();
  try {
    const recipient = await resolveRecipient(options.db, address);
    if (!recipient) return reject();
    const [org, box, key] = await Promise.all([
      options.db.query.organization.findFirst({ where: eq(schema.organization.id, recipient.orgId), columns: { status: true, domain: true } }),
      options.db.query.mailbox.findFirst({ where: eq(schema.mailbox.id, recipient.mailboxId), columns: { isActive: true, isPersonal: true, isService: true } }),
      options.db.query.mailboxPgpKey.findFirst({ where: eq(schema.mailboxPgpKey.mailboxId, recipient.mailboxId) }),
    ]);
    // Recheck current domain state even when resolver routing facts are cached.
    if (org?.status !== 'active' || org.domain !== options.domain || !box?.isActive || !box.isPersonal || box.isService) return reject();
    if (!key) return reject(true);
    // A revoked key without successor: the mailbox no longer receives mail.
    if (key.revokedAt) return reject();
    const certificate = await readRecipientKey(key.publicKeyArmored);
    if (certificate.getFingerprint().toUpperCase() !== key.fingerprint) return reject(true);
    return Response.json({ action: 'accept' }, { headers: { 'cache-control': 'no-store' } });
  } catch {
    // Database or certificate failures must not generate permanent bounces.
    return reject(true);
  }
}
