// SPDX-License-Identifier: Apache-2.0
import { error } from '@sveltejs/kit';
import { and, eq } from 'drizzle-orm';
import * as schema from '@doota/db/schema';
import type { DrizzleD1Database } from 'drizzle-orm/d1';
import { memberSendPolicy, type MemberSend } from '@doota/mail-core/send-scope';
import { writeInboundPlaintext, writeMemberSend } from '$lib/server/auth/organization-settings';
import { inboundPlaintextPolicy, type InboundPlaintext } from '@doota/mail-core/inbound-policy';
import { issueInvites, listInvites, MAX_ACTIVE_INVITES, revokeInvite } from '$lib/server/auth/invitations';

type InstallationEnv = { PGMAILCRYP_INSTALL_MODE?: string; PGMAILCRYP_DOMAIN?: string; PGMAILCRYP_WEB_ACCESS?: string; PGMAILCRYP_REGISTRATION?: string; PGP_SMTP_RELAY_URL?: string; PGP_SMTP_RELAY_TOKEN?: string };
export function bundledInstallation(env: InstallationEnv | undefined) {
  if (!env?.PGMAILCRYP_INSTALL_MODE) return null;
  const domain = env.PGMAILCRYP_DOMAIN ?? '';
  if (env.PGMAILCRYP_INSTALL_MODE !== 'isolated-local-test' || domain.length > 253 || !domain.includes('.') || !domain.split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
    error(503, 'Configuration de l’installation groupée invalide.');
  }
  return { mode: 'isolated-local-test' as const, domain };
}

export const BUNDLED_ORG_ID = 'pgmailcryp-bundled';

/** Self-registration is opened explicitly by the installer, never by default. */
export function registrationOpen(env: InstallationEnv | undefined) { return !!bundledInstallation(env) && env?.PGMAILCRYP_REGISTRATION === 'open'; }

/** Tor Browser disables passkeys. This value is owned by the server process and
 * only drops the passkey: TOTP stays mandatory for elevated accounts. */
export function torAccess(env: InstallationEnv | undefined) { return env?.PGMAILCRYP_WEB_ACCESS === 'tor-only'; }

/** Only fixed health data crosses the bridge; never credentials or SMTP replies. */
export async function transportHealth(env: InstallationEnv | undefined) {
  if (!env?.PGP_SMTP_RELAY_URL || !env.PGP_SMTP_RELAY_TOKEN) return { state: 'unconfigured' as const };
  try {
    const url = new URL(env.PGP_SMTP_RELAY_URL);
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname))) return { state: 'unconfigured' as const };
    url.pathname = '/health'; url.search = ''; url.hash = '';
    const response = await fetch(url, { headers: { authorization: `Bearer ${env.PGP_SMTP_RELAY_TOKEN}` }, redirect: 'manual', signal: AbortSignal.timeout(5000) });
    const ready = response.status === 200 && (await response.json() as { code?: string }).code === 'READY';
    return { state: ready ? 'ready' as const : 'unavailable' as const };
  } catch { return { state: 'unavailable' as const }; }
}

/** The installation's superadmin, with every second factor this access mode allows. */
async function requireInstallationAdmin(db: DrizzleD1Database<typeof schema>, userId: string | undefined, env: InstallationEnv | undefined) {
  if (!userId) error(401, 'Authentification requise.');
  const actor = await db.query.user.findFirst({ where: eq(schema.user.id, userId) });
  if (actor?.role !== 'superadmin' || !actor.twoFactorEnabled || (!torAccess(env) && !await db.$count(schema.passkey, eq(schema.passkey.userId, userId)))) error(403, torAccess(env) ? 'Administrateur avec double authentification requis.' : 'Administrateur avec double authentification et passkey requis.');
  const config = bundledInstallation(env);
  if (!config) error(404, 'Installation groupée non configurée.');
  const organization = await db.query.organization.findFirst({ where: eq(schema.organization.domain, config.domain) });
  return { config, organization, actorId: userId };
}

/** Members write only to internal addresses until the administrator opens it. */
export async function setMemberSend(db: DrizzleD1Database<typeof schema>, userId: string | undefined, env: InstallationEnv | undefined, memberSend: MemberSend) {
  const { organization } = await requireInstallationAdmin(db, userId, env);
  if (!organization || memberSendPolicy(organization.metadata) === undefined) error(409, 'Termine la configuration initiale avant de choisir ce réglage.');
  await writeMemberSend(db, organization, memberSend);
  return { memberSend };
}

/** Plaintext Internet mail is refused at SMTP time unless the administrator accepts it. */
export async function setInboundPlaintext(db: DrizzleD1Database<typeof schema>, userId: string | undefined, env: InstallationEnv | undefined, inboundPlaintext: InboundPlaintext) {
  const { organization } = await requireInstallationAdmin(db, userId, env);
  if (!organization || inboundPlaintextPolicy(organization.metadata) === undefined) error(409, 'Termine la configuration initiale avant de choisir ce réglage.');
  await writeInboundPlaintext(db, organization, inboundPlaintext);
  return { inboundPlaintext };
}

export async function installationStatus(db: DrizzleD1Database<typeof schema>, userId: string | undefined, env: InstallationEnv | undefined) {
  const { config, organization, actorId } = await requireInstallationAdmin(db, userId, env);
  const boxes = organization ? await db.select({ id: schema.mailbox.id, address: schema.mailbox.address, fingerprint: schema.mailboxPgpKey.fingerprint })
    .from(schema.mailbox).innerJoin(schema.mailboxAccess, eq(schema.mailboxAccess.mailboxId, schema.mailbox.id))
    .leftJoin(schema.mailboxPgpKey, eq(schema.mailboxPgpKey.mailboxId, schema.mailbox.id))
    .where(and(eq(schema.mailbox.orgId, organization.id), eq(schema.mailboxAccess.userId, actorId), eq(schema.mailbox.isPersonal, true), eq(schema.mailbox.isService, false), eq(schema.mailbox.isActive, true), eq(schema.mailboxAccess.canSend, true), eq(schema.mailboxAccess.assignedOnly, false))) : [];
  return { ...config, transport: await transportHealth(env), mailboxes: boxes, domainConfigured: !!organization && organization.status === 'active', memberSend: memberSendPolicy(organization?.metadata) ?? 'internal', inboundPlaintext: inboundPlaintextPolicy(organization?.metadata) ?? 'reject', registration: registrationOpen(env), invitations: await listInvites(db) };
}

/** Single-use registration codes, shown to the administrator only once. */
export async function createInvitations(db: DrizzleD1Database<typeof schema>, userId: string | undefined, env: InstallationEnv | undefined, count: number) {
  const { actorId } = await requireInstallationAdmin(db, userId, env);
  try { return { codes: await issueInvites(db, actorId, count) }; }
  catch (cause) { if (cause instanceof RangeError) error(409, `Au plus ${MAX_ACTIVE_INVITES} invitations actives. Retire celles qui ne servent plus.`); throw cause; }
}

export async function revokeInvitation(db: DrizzleD1Database<typeof schema>, userId: string | undefined, env: InstallationEnv | undefined, id: string) {
  await requireInstallationAdmin(db, userId, env);
  if (!await revokeInvite(db, id)) error(404, 'Invitation introuvable ou déjà utilisée.');
  return { revoked: true };
}
