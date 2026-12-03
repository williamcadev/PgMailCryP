// SPDX-License-Identifier: Apache-2.0
// Escape hatch: the organization row is an auth table. Callers authorize first
// (installation administrator with every available second factor).
import { eq } from 'drizzle-orm';
import type { DrizzleD1Database } from 'drizzle-orm/d1';
import * as schema from '@doota/db/schema';
import { withMemberSend, type MemberSend } from '@doota/mail-core/send-scope';
import { withInboundPlaintext, type InboundPlaintext } from '@doota/mail-core/inbound-policy';

export async function writeMemberSend(db: DrizzleD1Database<typeof schema>, organization: { id: string; metadata: string | null }, memberSend: MemberSend) {
  await db.update(schema.organization).set({ metadata: withMemberSend(organization.metadata, memberSend) }).where(eq(schema.organization.id, organization.id));
}

export async function writeInboundPlaintext(db: DrizzleD1Database<typeof schema>, organization: { id: string; metadata: string | null }, inboundPlaintext: InboundPlaintext) {
  await db.update(schema.organization).set({ metadata: withInboundPlaintext(organization.metadata, inboundPlaintext) }).where(eq(schema.organization.id, organization.id));
}
