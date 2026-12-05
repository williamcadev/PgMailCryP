// SPDX-License-Identifier: Apache-2.0
/**
 * Auth boundary — escape hatches.
 *
 * The only place in app code allowed to reach Better Auth internals
 * (`$context` / `internalAdapter`) or write Better Auth-owned tables directly.
 * Each function here exists because the sanctioned paths (auth.api mutations /
 * databaseHooks) can't express it; the reason is documented inline. Everything
 * else must import from the boundary, never from Better Auth guts.
 *
 * A grep guard (scripts/check-auth-boundary.mjs, run in `pnpm check`) blocks
 * `$context` / `internalAdapter` / auth-schema imports anywhere outside
 * `src/lib/server/auth/`, so this can't regress.
 */
import { and, eq, gt } from "drizzle-orm";
import type { DrizzleD1Database } from "drizzle-orm/d1";
import { getRequestEvent } from "$app/server";
import * as schema from "@doota/db/schema";
import { invalidateDomainCache } from "@doota/db/org-domains";
import { tryCatch } from "$lib/utils/try-catch.js";
import type { Auth } from "$lib/server/auth.js";
import type { ZoneOnboardStatus } from "$lib/server/cloudflare.js";
import { SETUP_TOKEN } from '$app/env/private';
import { error } from '@sveltejs/kit';
import { BUNDLED_ORG_ID, bundledInstallation, registrationOpen } from '$lib/server/installation';
import { ACCOUNT_ID_LENGTH, generateAccountId } from '$lib/shared/account-id';
import * as mail from '@doota/db/mail.schema';
import { bundledCompleteSchema, bundledReserveSchema } from '$lib/shared/model/auth.zod.schema';
import { readRecipientKey } from '@doota/mail-core/pgp';
import { accountStatement } from '$lib/shared/pgp-proof';
import { challengeValue, verifyKeyProof } from './pgp-proof';
import { consumeInvite, inviteIsValid, restoreInvite } from './invitations';

type Ctx = Awaited<Auth["$context"]>;
type Db = DrizzleD1Database<typeof schema>;

/**
 * Better Auth context + db for the current request. `$context` lives only here.
 * Every escape hatch runs inside a request (remote functions / load), so
 * getRequestEvent is always available.
 */
async function reqCtx(): Promise<{ db: Db; ctx: Ctx }> {
  const { locals } = getRequestEvent();
  return { db: locals.db, ctx: await locals.auth.$context };
}

// ---------------------------------------------------------------------------
// D1 — genesis super-admin
// ---------------------------------------------------------------------------

/**
 * Escape hatch — create the first super-admin (web setup wizard).
 *
 * Why no sanctioned path: at genesis there is no admin session to authorize
 * `auth.api.createUser` (admin plugin), and `emailAndPassword.disableSignUp`
 * blocks `auth.api.signUpEmail`. So the first credentialed account must be
 * minted through the internal adapter. `databaseHooks.user.create.before` still
 * runs and forces role=superadmin for the first user, so the role isn't set here.
 *
 * Atomic: if the password link fails the user is rolled back, otherwise the
 * userCount === 0 gate would wedge on retry behind an orphaned, passwordless row.
 *
 * (The break-glass CLI `scripts/reset-admin.mjs` is a separate floor: it runs
 * outside the Worker runtime with no bindings, so it uses raw wrangler SQL and
 * cannot route through here.)
 */
export async function createGenesisSuperadmin(input: {
  name: string;
  email: string;
  password: string;
  image?: string;
}): Promise<{ id: string }> {
  const { ctx } = await reqCtx();
  const createdUser = await ctx.internalAdapter.createUser({
    email: input.email,
    name: input.name,
    image: input.image,
    createdAt: new Date(),
    updatedAt: new Date(),
  }, { method: "admin" });
  if (!createdUser) throw new Error("Genesis createUser returned no user.");

  const { error: linkError } = await tryCatch(
    ctx.internalAdapter.linkAccount({
      providerId: "credential",
      accountId: createdUser.id,
      userId: createdUser.id,
      password: await ctx.password.hash(input.password),
    }),
  );
  if (linkError) {
    await tryCatch(ctx.internalAdapter.deleteUser(createdUser.id));
    throw linkError;
  }
  return { id: createdUser.id };
}

/**
 * Bundled accounts have no password: the mailbox's OpenPGP key is the
 * credential (see auth/pgp-sign-in.ts). Creation takes two requests so the key
 * can carry the final address in its user ID:
 *
 * 1. reserve: check the setup token or invitation, draw a free identifier and
 *    a challenge, remember them for 30 minutes;
 * 2. complete: the browser generated the key for <id>@<domain> and signed the
 *    challenge with it. The invitation is consumed only now, and the user,
 *    membership, mailbox, grant and published key appear together.
 */
const RESERVATION_TTL_MS = 30 * 60_000;
type Reservation = { accountId: string; name: string; kind: 'setup' | 'register'; invitation?: string; challenge: string };

async function drawFreeAccountId(db: Db, domain: string) {
  for (let attempt = 0; attempt < 8; attempt++) {
    const candidate = generateAccountId();
    const address = `${candidate}@${domain}`;
    const taken = await db.query.user.findFirst({ where: eq(schema.user.email, address), columns: { id: true } })
      ?? await db.query.mailbox.findFirst({ where: eq(mail.mailbox.address, address), columns: { id: true } });
    if (!taken) return candidate;
  }
  error(503, 'Impossible de réserver un identifiant. Réessaie.');
}

function bundledContext() {
  const { locals, platform } = getRequestEvent();
  const config = bundledInstallation(platform?.env);
  if (!config) error(400, 'Installation groupée non configurée.');
  return { db: locals.db, config, env: platform?.env };
}

export async function reserveBundledAccount(input: Parameters<typeof bundledReserveSchema.parse>[0]) {
  const value = bundledReserveSchema.parse(input);
  const { db, config, env } = bundledContext();
  if (`${'x'.repeat(ACCOUNT_ID_LENGTH)}@${config.domain}`.length > 254) error(400, 'Adresse de messagerie trop longue.');
  const users = await db.$count(schema.user);
  if (value.setupToken !== undefined) {
    if (!SETUP_TOKEN || value.setupToken !== SETUP_TOKEN) error(403, 'Jeton de configuration invalide.');
    if (users) error(409, 'La configuration initiale est déjà terminée.');
  } else {
    if (!registrationOpen(env)) error(403, 'Les inscriptions sont fermées sur ce serveur.');
    const org = await db.query.organization.findFirst({ where: eq(schema.organization.id, BUNDLED_ORG_ID), columns: { domain: true } });
    if (!org || org.domain !== config.domain || !users) error(409, 'Ce serveur n’est pas encore configuré par son administrateur.');
    const recent = await db.$count(schema.user, gt(schema.user.createdAt, new Date(Date.now() - 3_600_000)));
    if (recent >= REGISTRATIONS_PER_HOUR) error(429, 'Trop de comptes créés depuis une heure. Réessaie plus tard.');
    if (!value.invitation || !await inviteIsValid(db, value.invitation)) error(403, 'Code d’invitation invalide, déjà utilisé ou expiré.');
  }
  const accountId = await drawFreeAccountId(db, config.domain);
  const reservation = challengeValue(12), challenge = challengeValue();
  const pending: Reservation = { accountId, name: value.name, kind: value.setupToken !== undefined ? 'setup' : 'register', invitation: value.invitation, challenge };
  const { ctx } = await reqCtx();
  await ctx.internalAdapter.createVerificationValue({ identifier: `pgp-account:${reservation}`, value: JSON.stringify(pending), expiresAt: new Date(Date.now() + RESERVATION_TTL_MS) });
  return { reservation, accountId, address: `${accountId}@${config.domain}`, challenge };
}

export async function completeBundledAccount(input: Parameters<typeof bundledCompleteSchema.parse>[0]) {
  const value = bundledCompleteSchema.parse(input);
  const { db, config } = bundledContext();
  const { ctx } = await reqCtx();
  const record = await ctx.internalAdapter.consumeVerificationValue(`pgp-account:${value.reservation}`);
  if (!record || new Date(record.expiresAt) < new Date()) error(410, 'Réservation expirée. Recommence la création du compte.');
  const pending = JSON.parse(record.value) as Reservation;
  const address = `${pending.accountId}@${config.domain}`;
  let key;
  try { key = await readRecipientKey(value.publicKeyArmored); } catch { error(400, 'Clé publique OpenPGP invalide.'); }
  if (!key.getUserIDs().some((uid) => uid === address || uid.endsWith(`<${address}>`))) error(400, 'La clé ne porte pas l’adresse réservée.');
  const fingerprint = key.getFingerprint().toUpperCase();
  const origin = getRequestEvent().request.headers.get('origin') ?? '';
  if (!origin || !await verifyKeyProof(accountStatement({ origin, account: address, fingerprint, challenge: pending.challenge }), value.signature, key)) error(400, 'La signature de la clé est invalide.');

  if (pending.kind === 'setup') {
    if (await db.$count(schema.user)) error(409, 'La configuration initiale est déjà terminée.');
    const claim = await db.insert(schema.organization).values({ id: BUNDLED_ORG_ID, name: config.domain, slug: BUNDLED_ORG_ID, domain: config.domain, status: 'active', metadata: JSON.stringify({ mode: config.mode }), createdAt: new Date() }).onConflictDoNothing().returning();
    if (!claim.length) error(409, 'Une configuration est déjà en cours ou interrompue. Les données existantes sont conservées.');
    invalidateDomainCache();
    try {
      return await createBundledAccount(db, BUNDLED_ORG_ID, 'owner', pending, address, key.armor(), fingerprint);
    } catch (cause) {
      // A failed account must leave genesis retryable.
      if (await db.$count(schema.user)) throw cause;
      await db.delete(schema.organization).where(eq(schema.organization.id, BUNDLED_ORG_ID));
      invalidateDomainCache();
      throw cause;
    }
  }
  const invitation = pending.invitation ? await consumeInvite(db, pending.invitation) : null;
  if (!invitation) error(403, 'Code d’invitation invalide, déjà utilisé ou expiré.');
  try {
    return await createBundledAccount(db, BUNDLED_ORG_ID, 'member', pending, address, key.armor(), fingerprint);
  } catch (cause) {
    await restoreInvite(db, invitation);
    throw cause;
  }
}

/** User without any password, then membership, mailbox, grant and published
 * key in one batch; any failure deletes the user so nothing half-made remains. */
async function createBundledAccount(db: Db, orgId: string, role: 'owner' | 'member', pending: Reservation, address: string, publicKeyArmored: string, fingerprint: string) {
  const { ctx } = await reqCtx();
  if (await db.query.user.findFirst({ where: eq(schema.user.email, address), columns: { id: true } })) error(409, 'Cet identifiant vient d’être pris. Recommence.');
  const user = await ctx.internalAdapter.createUser({ email: address, name: pending.name, createdAt: new Date(), updatedAt: new Date() }, { method: "openpgp-key" });
  if (!user) throw new Error('createUser returned no user');
  try {
    const mailboxId = crypto.randomUUID();
    await db.batch([
      db.insert(schema.member).values({ id: crypto.randomUUID(), organizationId: orgId, userId: user.id, role, createdAt: new Date() }),
      db.insert(mail.mailbox).values({ id: mailboxId, orgId, localPart: pending.accountId, address, displayName: pending.name, isPersonal: true, searchIndexed: false }),
      db.insert(mail.mailboxAccess).values({ userId: user.id, mailboxId, canManage: true, canSend: true }),
      db.insert(mail.mailboxPgpKey).values({ mailboxId, publicKeyArmored, fingerprint }),
    ]);
    return { id: user.id, mailboxId, accountId: pending.accountId, address };
  } catch (cause) {
    await ctx.internalAdapter.deleteUser(user.id);
    throw cause;
  }
}

/** Accounts created per hour, for every visitor together: behind Tor all
 * visitors share one address, so a per-IP limit would not separate them. */
export const REGISTRATIONS_PER_HOUR = 10;

// ---------------------------------------------------------------------------
// D2 — namespaced token store (recovery-email links, pwreset codes, throttles)
// ---------------------------------------------------------------------------

/**
 * Escape hatch — mint/read/consume short-lived tokens in Better Auth's
 * `verification` table under namespaced identifiers.
 *
 * Why no sanctioned path: Better Auth exposes no `auth.api` to write arbitrary
 * verification values. Our recovery-email verification links, password-reset
 * codes, and per-user send throttles reuse this BA-owned table rather than add a
 * parallel one. All reads/writes are confined here.
 */
export const tokenStore = {
  /** Store a token; expires after ttlMs. */
  async issue(identifier: string, value: string, ttlMs: number): Promise<void> {
    const { ctx } = await reqCtx();
    await ctx.internalAdapter.createVerificationValue({
      identifier,
      value,
      expiresAt: new Date(Date.now() + ttlMs),
    });
  },
  /** One-shot: return + delete the record for an identifier (null if absent). */
  async consume(identifier: string): Promise<{ value: string } | null> {
    const { ctx } = await reqCtx();
    const rec = await ctx.internalAdapter.consumeVerificationValue(identifier);
    return rec ? { value: rec.value } : null;
  },
  /** Read the active (unexpired) record for an identifier without consuming. */
  async peek(
    identifier: string,
  ): Promise<{ id: string; value: string } | null> {
    const { db } = await reqCtx();
    const rec = await db.query.verification.findFirst({
      where: and(
        eq(schema.verification.identifier, identifier),
        gt(schema.verification.expiresAt, new Date()),
      ),
    });
    return rec ? { id: rec.id, value: rec.value } : null;
  },
  /** Delete every record with this identifier (e.g. drop a prior reset code). */
  async dropByIdentifier(identifier: string): Promise<void> {
    const { db } = await reqCtx();
    await db
      .delete(schema.verification)
      .where(eq(schema.verification.identifier, identifier));
  },
  /** Delete a single record by row id (consume-on-success for peeked codes). */
  async dropById(id: string): Promise<void> {
    const { db } = await reqCtx();
    await db.delete(schema.verification).where(eq(schema.verification.id, id));
  },
};

/**
 * Per-key send throttle over the token store: true = allowed (marker set),
 * false = a live marker already exists (caller should back off). Dedupes the
 * "one request per window" pattern shared by recovery-email + password-reset.
 */
export async function throttleAllows(
  identifier: string,
  windowMs: number,
): Promise<boolean> {
  if (await tokenStore.peek(identifier)) return false;
  await tokenStore.issue(identifier, "1", windowMs);
  return true;
}

// ---------------------------------------------------------------------------
// D3 — app-owned user flags stored on the Better Auth `user` row
// ---------------------------------------------------------------------------

type UserAuthFlags = Partial<{
  recoveryEmailVerified: boolean;
  recoveryEmailVerifiedAt: number | null;
  mustChangePassword: boolean;
  onboardedAt: number;
  /** Inviter's user id, stamped once at provision time (invite chain). */
  invitedByUserId: string;
}>;

/**
 * Escape hatch — set app-owned boolean/timestamp flags that live on the BA
 * `user` row (recoveryEmailVerified, mustChangePassword, onboardedAt, ...).
 *
 * Why no sanctioned path: `auth.api` has no way to set custom additionalFields
 * on a user by id (self-update only covers input:true fields; these are
 * input:false, server-managed). Uses the internal adapter so
 * `databaseHooks.user.update.*` still runs.
 */
export async function setUserAuthFlags(
  userId: string,
  flags: UserAuthFlags,
): Promise<void> {
  const { ctx } = await reqCtx();
  await ctx.internalAdapter.updateUser(userId, flags);
}

/**
 * Escape hatch — stamp onboardedAt via the internal adapter so the session's
 * cached user (KV secondary storage + cookie cache) is refreshed alongside it
 * (updateUser → refreshUserSessions). A raw D1 write would leave the KV session
 * snapshot reporting onboardedAt=null, defeating the request-hook fast path.
 *
 * Takes the auth instance explicitly rather than via getRequestEvent: the caller
 * is the request hook, and `$context` resolves independent of the request event.
 * An onboardedAt-only update triggers no user.update side effect (the hook reacts
 * only to a recoveryEmail change).
 */
export async function stampOnboarded(auth: Auth, userId: string): Promise<void> {
  const ctx = await auth.$context;
  await ctx.internalAdapter.updateUser(userId, { onboardedAt: Date.now() });
}

/**
 * Escape hatch — purge a user's org memberships.
 *
 * Why no sanctioned path: admin.removeUser deletes the user + sessions + accounts
 * but doesn't cascade the organization plugin's `member` table, and D1's FK
 * cascade is unreliable at runtime. `auth.api.removeMember` keys on a
 * member-id/email (version-fragile), so a direct delete-by-userId is the robust
 * purge. Call before auth.api.removeUser so no orphan membership rows survive.
 */
export async function purgeUserMemberships(userId: string): Promise<void> {
  const { db } = await reqCtx();
  await db.delete(schema.member).where(eq(schema.member.userId, userId));
}

// ---------------------------------------------------------------------------
// D4 — organization onboarding lifecycle fields
// ---------------------------------------------------------------------------

/**
 * Escape hatch — write an org's onboarding lifecycle fields (status, zoneId).
 *
 * Why no sanctioned path: these are `input:false` org additionalFields, so
 * `auth.api.updateOrganization` refuses to set them. Written via Drizzle, then
 * `invalidateDomainCache()` to mirror the org plugin's afterUpdateOrganization
 * hook. A raw write would skip it and leave the served-domain cache stale after
 * a domain goes active (finding F1).
 */
export async function setOrgLifecycle(
  orgId: string,
  status: ZoneOnboardStatus,
  zoneId?: string,
): Promise<void> {
  const { db } = await reqCtx();
  await db
    .update(schema.organization)
    .set(zoneId ? { status, zoneId } : { status })
    .where(eq(schema.organization.id, orgId));
  invalidateDomainCache();
}
