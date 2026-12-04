// SPDX-License-Identifier: Apache-2.0
/**
 * Delivery status notifications (RFC 3464) for messages this server sent.
 *
 * A remote server that accepted a message and then failed to deliver it
 * answers with a plaintext report from the null sender. The plaintext policy
 * would refuse it, and the writer would never learn of the failure. Instead,
 * a report is recognized only when it names a submission of this server
 * (Message-ID <uuid@domain>) and is addressed to that submission's sender.
 * Its per-recipient action and status code are recorded on the outbox; the
 * report itself (free text, quoted headers) is discarded, never stored.
 */
import { and, eq, inArray } from 'drizzle-orm';
import type { DrizzleD1Database } from 'drizzle-orm/d1';
import * as schema from '@doota/db/schema';

type Headers = ReadonlyArray<readonly [string, string]>;
export type DeliveryReport = {
  submissionId: string;
  domain: string;
  recipients: { address: string; action: 'failed' | 'delayed'; status: string | null }[];
};

const MAX_REPORT_CHARS = 2 * 1024 * 1024;
const unfold = (value: string) => value.replace(/\r?\n[ \t]+/g, ' ').trim();
const header = (headers: Headers, name: string) => headers.find(([key]) => key.trim().toLowerCase() === name)?.[1];

function splitHead(part: string): { headers: [string, string][]; body: string } {
  const match = /\r?\n\r?\n/.exec(part);
  const head = match ? part.slice(0, match.index) : part;
  const body = match ? part.slice(match.index + match[0].length) : '';
  const headers: [string, string][] = [];
  for (const line of unfold(head).split(/\r?\n/)) {
    const at = line.indexOf(':');
    if (at > 0) headers.push([line.slice(0, at).trim(), line.slice(at + 1).trim()]);
  }
  return { headers, body };
}

function boundaryOf(contentType: string): string | null {
  const match = /;\s*boundary\s*=\s*(?:"([^"]{1,200})"|([^\s;"]{1,200}))/i.exec(contentType);
  return match?.[1] ?? match?.[2] ?? null;
}

function parts(body: string, boundary: string): string[] {
  const chunks = body.split(new RegExp(`\\r?\\n?--${boundary.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:--)?[ \\t]*\\r?\\n?`));
  return chunks.slice(1).filter((chunk) => chunk.trim().length > 0).slice(0, 10);
}

/** Field blocks of a message/delivery-status body, separated by blank lines. */
function fieldBlocks(body: string): Map<string, string>[] {
  return body.split(/\r?\n[ \t]*\r?\n/).map((block) => {
    const fields = new Map<string, string>();
    for (const line of unfold(block).split(/\r?\n/)) {
      const at = line.indexOf(':');
      if (at > 0) fields.set(line.slice(0, at).trim().toLowerCase(), line.slice(at + 1).trim());
    }
    return fields;
  }).filter((fields) => fields.size > 0);
}

const SUBMISSION_ID = /^<([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})@([a-z0-9.-]{1,253})>$/i;
const ADDRESS = /^[^\s<>@"]{1,64}@[a-z0-9.-]{1,253}$/i;

/** Parse a delivery report that points to one of this server's submissions. */
export function parseDeliveryReport(headers: Headers, body: string): DeliveryReport | null {
  if (body.length > MAX_REPORT_CHARS) return null;
  const type = unfold(header(headers, 'content-type') ?? '');
  if (!/^multipart\/report\s*;/i.test(type) || !/;\s*report-type\s*=\s*"?delivery-status"?/i.test(type)) return null;
  const boundary = boundaryOf(type);
  if (!boundary) return null;
  let status: string | null = null, original: string | null = null;
  for (const part of parts(body, boundary)) {
    const { headers: partHeaders, body: partBody } = splitHead(part);
    const partType = (header(partHeaders, 'content-type') ?? 'text/plain').split(';')[0].trim().toLowerCase();
    if (['message/delivery-status', 'message/global-delivery-status'].includes(partType)) status ??= partBody;
    else if (['text/rfc822-headers', 'message/rfc822', 'message/global', 'message/global-headers'].includes(partType)) original ??= partBody;
  }
  if (!status || !original) return null;
  const messageId = header(splitHead(original).headers, 'message-id');
  const submission = messageId ? SUBMISSION_ID.exec(messageId.trim()) : null;
  if (!submission) return null;
  const recipients: DeliveryReport['recipients'] = [];
  for (const fields of fieldBlocks(status).slice(1, 51)) {
    const action = fields.get('action')?.toLowerCase();
    if (action !== 'failed' && action !== 'delayed') continue;
    const target = (fields.get('original-recipient') ?? fields.get('final-recipient') ?? '').replace(/^rfc822\s*;\s*/i, '').replace(/^<|>$/g, '').trim().toLowerCase();
    if (!ADDRESS.test(target)) continue;
    const code = fields.get('status')?.match(/^([245]\.\d{1,3}\.\d{1,3})\b/)?.[1] ?? null;
    recipients.push({ address: target, action, status: code });
  }
  return recipients.length ? { submissionId: submission[1].toLowerCase(), domain: submission[2].toLowerCase(), recipients } : null;
}

/**
 * Record a report on the matching submission. The report must be addressed
 * to the address that sent it; unknown submissions are ignored. Returns
 * whether anything matched, so the caller can refuse unrelated plaintext.
 */
export async function recordDeliveryReport(db: DrizzleD1Database<typeof schema>, report: DeliveryReport, deliveredTo: readonly string[]): Promise<boolean> {
  const submission = await db.query.pgpOutboxMessage.findFirst({ where: eq(schema.pgpOutboxMessage.id, report.submissionId) });
  if (!submission) return false;
  const sender = submission.fromAddress.toLowerCase();
  if (sender.split('@')[1] !== report.domain || !deliveredTo.some((address) => address.toLowerCase() === sender)) return false;
  const known = await db.query.pgpOutboxRecipient.findMany({ where: eq(schema.pgpOutboxRecipient.submissionId, submission.id) });
  let matched = false;
  for (const item of report.recipients) {
    const recipient = known.find((row) => row.address.toLowerCase() === item.address);
    if (!recipient) continue;
    matched = true;
    // Only after this server handed the message on: a later local state wins.
    const target = and(eq(schema.pgpOutboxRecipient.submissionId, submission.id), eq(schema.pgpOutboxRecipient.address, recipient.address));
    if (item.action === 'failed') {
      await db.update(schema.pgpOutboxRecipient).set({ status: 'failed', errorCode: 'REMOTE_BOUNCE', remoteStatus: item.status, nextAttemptAt: null })
        .where(and(target, inArray(schema.pgpOutboxRecipient.status, ['sent', 'uncertain'])));
    } else {
      await db.update(schema.pgpOutboxRecipient).set({ errorCode: 'REMOTE_DELAYED', remoteStatus: item.status })
        .where(and(target, eq(schema.pgpOutboxRecipient.status, 'sent')));
    }
  }
  return matched;
}
