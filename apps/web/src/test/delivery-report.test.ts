// SPDX-License-Identifier: Apache-2.0
import { beforeEach, describe, expect, it } from 'vitest';
import * as schema from '@doota/db/schema';
import { makeDb } from './mail-db';
import { parseDeliveryReport, recordDeliveryReport } from '@doota/mail-core/delivery-report';
import { deliveryLabel } from '$lib/shared/delivery-label';

const ID = '0f8fad5b-d9cb-469f-a165-70867728950e';
const FROM = 'k7q2m9xd4p@example.test';
let db: any;

function report(messageId = `<${ID}@example.test>`, action = 'failed', status = '5.1.1 (no such user)') {
  const body = [
    '--b1', 'Content-Type: text/plain', '', 'Delivery failed.',
    '--b1', 'Content-Type: message/delivery-status', '', 'Reporting-MTA: dns; mx.remote.test', '',
    'Final-Recipient: rfc822; bob@remote.test', `Action: ${action}`, `Status: ${status}`, '',
    '--b1', 'Content-Type: text/rfc822-headers', '', `Message-ID: ${messageId}`, 'Subject: ...', '',
    '--b1--', ''].join('\r\n');
  return { headers: [['Content-Type', 'multipart/report; report-type=delivery-status; boundary="b1"']] as [string, string][], body };
}

beforeEach(async () => {
  db = await makeDb();
  await db.insert(schema.organization).values({ id: 'org', name: 'example.test', slug: 'org', domain: 'example.test', status: 'active', createdAt: new Date() });
  await db.insert(schema.user).values({ id: 'user', email: FROM, name: 'A', role: 'member' });
  await db.insert(schema.mailbox).values({ id: 'box', orgId: 'org', localPart: 'k7q2m9xd4p', address: FROM, isPersonal: true, searchIndexed: false });
  await db.insert(schema.pgpOutboxMessage).values({ id: ID, mailboxId: 'box', userId: 'user', fromAddress: FROM, r2Key: 'k', requestHash: 'h', envelopeRecipients: '["bob@remote.test"]', prepared: true });
  await db.insert(schema.pgpOutboxRecipient).values({ submissionId: ID, address: 'bob@remote.test', status: 'sent' });
});

describe('delivery reports', () => {
  it('parses a report about one of our submissions', () => {
    const { headers, body } = report();
    expect(parseDeliveryReport(headers, body)).toEqual({ submissionId: ID, domain: 'example.test', recipients: [{ address: 'bob@remote.test', action: 'failed', status: '5.1.1' }] });
  });
  it('ignores reports about other messages, successes and other content', () => {
    expect(parseDeliveryReport(report('<abc@example.test>').headers, report('<abc@example.test>').body)).toBeNull();
    expect(parseDeliveryReport(report(undefined, 'delivered').headers, report(undefined, 'delivered').body)).toBeNull();
    expect(parseDeliveryReport([['Content-Type', 'text/plain']], 'hello')).toBeNull();
  });
  it('records a bounce only when addressed to the sender', async () => {
    const { headers, body } = report();
    const parsed = parseDeliveryReport(headers, body)!;
    expect(await recordDeliveryReport(db, parsed, ['someone@example.test'])).toBe(false);
    expect(await recordDeliveryReport(db, parsed, [FROM])).toBe(true);
    const row = await db.query.pgpOutboxRecipient.findFirst();
    expect(row).toMatchObject({ status: 'failed', errorCode: 'REMOTE_BOUNCE', remoteStatus: '5.1.1' });
    expect(deliveryLabel(row)).toContain('refusé par le serveur du destinataire (5.1.1)');
  });
  it('marks a delay without failing the message', async () => {
    const { headers, body } = report(undefined, 'delayed', '4.4.7');
    expect(await recordDeliveryReport(db, parseDeliveryReport(headers, body)!, [FROM])).toBe(true);
    const row = await db.query.pgpOutboxRecipient.findFirst();
    expect(row).toMatchObject({ status: 'sent', errorCode: 'REMOTE_DELAYED' });
    expect(deliveryLabel(row)).toContain('retardée');
  });
});
