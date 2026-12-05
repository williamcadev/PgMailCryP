// SPDX-License-Identifier: Apache-2.0
import { eq } from 'drizzle-orm';
import type { DrizzleD1Database } from 'drizzle-orm/d1';
import * as schema from '@doota/db/schema';
import { ingressAuthorized, MAX_INGRESS_BYTES } from '@doota/mail-core/ingress';
import { inboundPlaintextPolicy, isPgpMimeMessage } from '@doota/mail-core/inbound-policy';
import { parseDeliveryReport, recordDeliveryReport } from '@doota/mail-core/delivery-report';
import { resolveRecipient } from '@doota/mail-core/resolver';
import { pgpAddress } from '@doota/mail-core/pgp-wire';
import { diskRefusal, mailboxRefusal, type Storage } from '@doota/mail-core/storage-policy';

const MAX_HOOK_BYTES = Math.ceil(MAX_INGRESS_BYTES * 1.4) + 256 * 1024;
const json = (body: unknown) => Response.json(body, { headers: { 'cache-control': 'no-store' } });
const reply = (status: number, enhanced_status: string, message: string) => json({ action: 'reject', response: { status, enhanced_status, message } });

/**
 * Stalwart MTA Hook v1, DATA stage on the public port only. Refuses, inside the
 * SMTP transaction, any message that is not PGP/MIME encrypted, unless the
 * administrator accepts plaintext. The one exception is a delivery report
 * (null sender) about a message this server sent: its status is recorded on
 * the outbox and the report is discarded. Reads the message only to decide; never
 * stores or logs it. Ordinary HTTP errors become temporary SMTP failures.
 */
export async function handleStalwartContent(request: Request, options: {
  db: DrizzleD1Database<typeof schema>; domain?: string; token?: string; storage?: Storage; quota?: number;
}): Promise<Response> {
  if (!options.token || !options.domain) return new Response('Content policy unavailable', { status: 503 });
  if (!ingressAuthorized(request, options.token)) return new Response('Unauthorized', { status: 401 });
  if (request.method !== 'POST') return new Response('Method not allowed', { status: 405, headers: { Allow: 'POST' } });
  let headers: [string, string][], body: string, sender: string | null, recipients: string[], messageBytes = 0;
  try {
    const reader = request.body?.getReader();
    if (!reader) return new Response('Missing payload', { status: 400 });
    const chunks: Uint8Array[] = []; let size = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      // Larger than anything the pipeline accepts: a permanent, explicit refusal.
      if (size > MAX_HOOK_BYTES) { await reader.cancel(); return reply(552, '5.3.4', 'Message too large'); }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size); let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
    const payload = JSON.parse(new TextDecoder().decode(bytes));
    const message = payload?.message;
    if (payload?.context?.stage !== 'data' || payload.context.protocol?.version !== 1 || !message || typeof message.contents !== 'string' ||
        !Array.isArray(message.headers) || message.headers.length > 1000 ||
        !message.headers.every((item: unknown) => Array.isArray(item) && item.length === 2 && typeof item[0] === 'string' && typeof item[1] === 'string')) {
      return new Response('Invalid content hook payload', { status: 400 });
    }
    headers = message.headers; body = message.contents;
    messageBytes = typeof message.size === 'number' ? message.size : body.length;
    const envelope = payload.envelope;
    sender = typeof envelope?.from?.address === 'string' ? envelope.from.address : null;
    recipients = Array.isArray(envelope?.to) ? envelope.to.map((item: { address?: unknown }) => item?.address).filter((item: unknown): item is string => typeof item === 'string').slice(0, 100) : [];
  } catch { return new Response('Invalid content hook payload', { status: 400 }); }
  try {
    const org = await options.db.query.organization.findFirst({ where: eq(schema.organization.domain, options.domain), columns: { metadata: true } });
    if (inboundPlaintextPolicy(org?.metadata) === 'accept' || isPgpMimeMessage(headers, body)) {
      // Only now is the message worth storing: check room for it.
      const full = diskRefusal(options.storage, messageBytes);
      if (full) return reply(full.status, full.enhanced_status, full.message);
      if (options.storage && options.quota) {
        const boxes: string[] = [];
        for (const address of recipients) {
          let local: string; try { local = pgpAddress(address); } catch { continue; }
          if (local.split('@')[1] !== options.domain) continue;
          const found = await resolveRecipient(options.db, local);
          if (found) boxes.push(found.mailboxId);
        }
        const over = mailboxRefusal(options.storage, [...new Set(boxes)], options.quota, messageBytes);
        if (over) return reply(over.status, over.enhanced_status, over.message);
      }
      return json({ action: 'accept' });
    }
    // A failure report for one of our own submissions, from the null sender:
    // record its status on the outbox, then discard it (never stored).
    if (sender === '') {
      const report = parseDeliveryReport(headers, body);
      if (report && await recordDeliveryReport(options.db, report, recipients)) return json({ action: 'discard' });
    }
    return reply(550, '5.7.1', 'Only OpenPGP (PGP/MIME) encrypted mail is accepted here');
  } catch {
    return reply(451, '4.3.0', 'Content policy temporarily unavailable');
  }
}
