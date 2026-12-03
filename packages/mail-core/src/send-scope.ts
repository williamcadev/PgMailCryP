// SPDX-License-Identifier: Apache-2.0
// A PgMailCryP administrator decides whether members may write outside the
// domains this server hosts. Administrators themselves are never restricted.
import { eq } from 'drizzle-orm';
import type { DrizzleD1Database } from 'drizzle-orm/d1';
import * as schema from '@doota/db/schema';
import { domainOf, routingForHost } from '@doota/db/org-domains';

export type MemberSend = 'internal' | 'external';
const ELEVATED = ['admin', 'superadmin'];

/** Only PgMailCryP organizations (metadata.mode) carry the policy; until an
 * administrator opens it, members write only to internal addresses. */
export function memberSendPolicy(metadata: string | null | undefined): MemberSend | undefined {
  let value: unknown;
  try { value = metadata ? JSON.parse(metadata) : undefined; } catch { return 'internal'; }
  if (!value || typeof value !== 'object' || !('mode' in value)) return undefined;
  return (value as { memberSend?: unknown }).memberSend === 'external' ? 'external' : 'internal';
}

export function withMemberSend(metadata: string | null | undefined, memberSend: MemberSend): string {
  const value = metadata ? JSON.parse(metadata) : {};
  return JSON.stringify({ ...value, memberSend });
}

/** Whether this user may only write to domains this server hosts. */
export async function internalOnly(db: DrizzleD1Database<typeof schema>, userId: string, orgId: string): Promise<boolean> {
  const [user, organization] = await Promise.all([
    db.query.user.findFirst({ where: eq(schema.user.id, userId), columns: { role: true } }),
    db.query.organization.findFirst({ where: eq(schema.organization.id, orgId), columns: { metadata: true } }),
  ]);
  if (ELEVATED.includes(user?.role ?? '')) return false;
  return memberSendPolicy(organization?.metadata) === 'internal';
}

/** Recipients this sender may not reach: none, or every external address. */
export async function blockedRecipients(db: DrizzleD1Database<typeof schema>, userId: string, orgId: string, addresses: string[]): Promise<string[]> {
  if (!await internalOnly(db, userId, orgId)) return [];
  const blocked: string[] = [];
  for (const address of addresses) if (!await routingForHost(db, domainOf(address))) blocked.push(address);
  return blocked;
}
