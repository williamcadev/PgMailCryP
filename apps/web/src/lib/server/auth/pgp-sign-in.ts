// SPDX-License-Identifier: Apache-2.0
/**
 * Sign-in with the mailbox's OpenPGP key instead of a password. The browser
 * opens the private key with its passphrase, signs a single-use challenge, and
 * the server checks the signature against the published public key. Neither
 * the passphrase nor the private key ever reaches the server.
 *
 * Elevated accounts still go through TOTP: the two-factor plugin's own
 * after-hook is reused for this path, unchanged.
 *
 * Without passwords, an open session must not be enough to weaken the
 * account: turning TOTP off, drawing new backup codes, adding or removing a
 * passkey and changing the published key all require a fresh signature with
 * the key ("confirmation"), bound to this session and valid ten minutes.
 */
import * as z from 'zod';
import { and, eq, gt } from 'drizzle-orm';
import type { DrizzleD1Database } from 'drizzle-orm/d1';
import type { BetterAuthPlugin } from 'better-auth';
import { APIError, createAuthEndpoint, createAuthMiddleware, getSessionFromCtx } from 'better-auth/api';
import { setSessionCookie } from 'better-auth/cookies';
import * as schema from '@doota/db/schema';
import { readRecipientKey } from '@doota/mail-core/pgp';
import { signInStatement, stepUpStatement } from '$lib/shared/pgp-proof';
import { challengeValue, verifyKeyProof } from './pgp-proof';
import { CHALLENGE_LIMIT, FAILURE_LIMIT, clearAttempts, countAttempt, limitReached } from './account-limits';

type Db = DrizzleD1Database<typeof schema>;
type AfterHandler = ReturnType<typeof createAuthMiddleware>;

const CHALLENGE_TTL_MS = 5 * 60_000;
export const STEP_UP_TTL_MS = 10 * 60_000;
export const STEP_UP_REQUIRED = 'STEP_UP_REQUIRED';
const refused = () => new APIError('UNAUTHORIZED', { message: 'Identifiant ou phrase de passe incorrect.' });
const tooMany = () => new APIError('TOO_MANY_REQUESTS', { message: 'Trop de tentatives pour cet identifiant. Réessaie dans un quart d’heure.' });

/** Better Auth endpoints that weaken or change how the account is protected. */
export const SENSITIVE_PATHS = [
  '/two-factor/disable', '/two-factor/enable', '/two-factor/generate-backup-codes',
  '/passkey/generate-register-options', '/passkey/verify-registration', '/passkey/delete-passkey', '/passkey/update-passkey',
];

/** Published, unrevoked key of the account's own personal mailbox, if any. */
export async function accountPublicKey(db: Db, userId: string, address: string) {
  const row = await db.select({ armored: schema.mailboxPgpKey.publicKeyArmored, fingerprint: schema.mailboxPgpKey.fingerprint, revokedAt: schema.mailboxPgpKey.revokedAt })
    .from(schema.mailbox)
    .innerJoin(schema.mailboxAccess, and(eq(schema.mailboxAccess.mailboxId, schema.mailbox.id), eq(schema.mailboxAccess.userId, userId)))
    .innerJoin(schema.mailboxPgpKey, eq(schema.mailboxPgpKey.mailboxId, schema.mailbox.id))
    .where(and(eq(schema.mailbox.address, address), eq(schema.mailbox.isPersonal, true), eq(schema.mailbox.isActive, true)))
    .get();
  if (!row || row.revokedAt) return null;
  const key = await readRecipientKey(row.armored);
  return key.getFingerprint().toUpperCase() === row.fingerprint ? key : null;
}

const stepUpIdentifier = (sessionId: string) => `pgp-step-up:${sessionId}`;

/** True while this session holds a recent confirmation with the key. */
export async function hasFreshStepUp(db: Db, sessionId: string): Promise<boolean> {
  const row = await db.query.verification.findFirst({
    where: and(eq(schema.verification.identifier, stepUpIdentifier(sessionId)), gt(schema.verification.expiresAt, new Date())),
    columns: { id: true },
  });
  return !!row;
}

/** A bundled account has no password: drop any credential left from before. */
async function dropPasswords(db: Db, userId: string) {
  await db.delete(schema.account).where(and(eq(schema.account.userId, userId), eq(schema.account.providerId, 'credential')));
}

export function pgpSignIn(options: { db?: Db; twoFactorAfter: AfterHandler; passwordSignIn: () => boolean }) {
  return {
    id: 'pgp-sign-in',
    endpoints: {
      pgpSignInChallenge: createAuthEndpoint('/sign-in/pgp/challenge', {
        method: 'POST',
        body: z.object({ email: z.string().trim().toLowerCase().max(254) }),
      }, async (ctx) => {
        // Same answer for every address: the challenge reveals nothing. The
        // count is per identifier, so one visitor cannot exhaust another's.
        const adapter = ctx.context.internalAdapter;
        if (await limitReached(adapter, FAILURE_LIMIT, ctx.body.email)) throw tooMany();
        if (await countAttempt(adapter, CHALLENGE_LIMIT, ctx.body.email) > CHALLENGE_LIMIT.max) throw tooMany();
        const challenge = challengeValue();
        const id = challengeValue(12);
        await adapter.createVerificationValue({
          identifier: `pgp-sign-in:${id}`,
          value: JSON.stringify({ email: ctx.body.email, challenge }),
          expiresAt: new Date(Date.now() + CHALLENGE_TTL_MS),
        });
        return ctx.json({ challengeId: id, challenge });
      }),
      pgpSignIn: createAuthEndpoint('/sign-in/pgp', {
        method: 'POST',
        body: z.object({ challengeId: z.string().min(8).max(64), signature: z.string().min(1).max(10_000) }),
      }, async (ctx) => {
        if (!options.db) throw refused();
        const adapter = ctx.context.internalAdapter;
        const record = await adapter.consumeVerificationValue(`pgp-sign-in:${ctx.body.challengeId}`);
        if (!record || new Date(record.expiresAt) < new Date()) throw refused();
        let pending: { email: string; challenge: string };
        try { pending = JSON.parse(record.value); } catch { throw refused(); }
        if (await limitReached(adapter, FAILURE_LIMIT, pending.email)) throw tooMany();
        const origin = ctx.request?.headers.get('origin') ?? ctx.headers?.get('origin');
        const fail = async () => { await countAttempt(adapter, FAILURE_LIMIT, pending.email); return refused(); };
        if (!origin) throw await fail();
        const found = await adapter.findUserByEmail(pending.email);
        if (!found?.user) throw await fail();
        const key = await accountPublicKey(options.db, found.user.id, pending.email).catch(() => null);
        if (!key) throw await fail();
        const statement = signInStatement({ origin, account: pending.email, challenge: pending.challenge });
        if (!await verifyKeyProof(statement, ctx.body.signature, key)) throw await fail();
        await clearAttempts(adapter, FAILURE_LIMIT, pending.email);
        await clearAttempts(adapter, CHALLENGE_LIMIT, pending.email);
        if (!options.passwordSignIn()) await dropPasswords(options.db, found.user.id);
        const session = await adapter.createSession(found.user.id);
        if (!session) throw new APIError('UNAUTHORIZED', { message: 'Session impossible à créer.' });
        await setSessionCookie(ctx, { session, user: found.user });
        return ctx.json({ redirect: false, token: session.token, user: { id: found.user.id } });
      }),
      pgpStepUpChallenge: createAuthEndpoint('/pgp/step-up/challenge', { method: 'POST' }, async (ctx) => {
        const current = await getSessionFromCtx(ctx);
        if (!current) throw new APIError('UNAUTHORIZED');
        const adapter = ctx.context.internalAdapter;
        if (await countAttempt(adapter, CHALLENGE_LIMIT, `step-up:${current.user.id}`) > CHALLENGE_LIMIT.max) throw tooMany();
        const challenge = challengeValue(), id = challengeValue(12);
        await adapter.createVerificationValue({
          identifier: `pgp-step-up-challenge:${id}`,
          value: JSON.stringify({ userId: current.user.id, sessionId: current.session.id, challenge }),
          expiresAt: new Date(Date.now() + CHALLENGE_TTL_MS),
        });
        return ctx.json({ challengeId: id, challenge, session: current.session.id, account: current.user.email });
      }),
      pgpStepUp: createAuthEndpoint('/pgp/step-up', {
        method: 'POST',
        body: z.object({ challengeId: z.string().min(8).max(64), signature: z.string().min(1).max(10_000) }),
      }, async (ctx) => {
        const current = await getSessionFromCtx(ctx);
        if (!current || !options.db) throw new APIError('UNAUTHORIZED');
        const adapter = ctx.context.internalAdapter;
        const account = `step-up:${current.user.id}`;
        if (await limitReached(adapter, FAILURE_LIMIT, account)) throw tooMany();
        const record = await adapter.consumeVerificationValue(`pgp-step-up-challenge:${ctx.body.challengeId}`);
        let pending: { userId: string; sessionId: string; challenge: string } | null = null;
        try { pending = record && new Date(record.expiresAt) > new Date() ? JSON.parse(record.value) : null; } catch { pending = null; }
        const origin = ctx.request?.headers.get('origin') ?? ctx.headers?.get('origin');
        const key = pending ? await accountPublicKey(options.db, current.user.id, current.user.email).catch(() => null) : null;
        const valid = !!pending && !!origin && !!key && pending.userId === current.user.id && pending.sessionId === current.session.id
          && await verifyKeyProof(stepUpStatement({ origin, account: current.user.email, session: current.session.id, challenge: pending.challenge }), ctx.body.signature, key);
        if (!valid) {
          await countAttempt(adapter, FAILURE_LIMIT, account);
          throw new APIError('UNAUTHORIZED', { message: 'La confirmation avec ta clé a échoué.' });
        }
        await clearAttempts(adapter, FAILURE_LIMIT, account);
        await adapter.deleteVerificationByIdentifier(stepUpIdentifier(current.session.id));
        await adapter.createVerificationValue({ identifier: stepUpIdentifier(current.session.id), value: current.user.id, expiresAt: new Date(Date.now() + STEP_UP_TTL_MS) });
        return ctx.json({ confirmedUntil: Date.now() + STEP_UP_TTL_MS });
      }),
    },
    hooks: {
      before: [{
        // Bundled installations have no passwords: the key is the credential.
        matcher: (context) => context.path === '/sign-in/email' && !options.passwordSignIn(),
        handler: createAuthMiddleware(async () => {
          throw new APIError('FORBIDDEN', { message: 'Connexion par mot de passe désactivée : utilise ton identifiant et ta phrase de passe OpenPGP.' });
        }),
      }, {
        // Without a password to ask for, these changes need a fresh key proof.
        matcher: (context) => !options.passwordSignIn() && SENSITIVE_PATHS.includes(context.path ?? ''),
        handler: createAuthMiddleware(async (ctx) => {
          const current = await getSessionFromCtx(ctx);
          if (!current || !options.db) return; // the endpoint itself refuses
          if (!await hasFreshStepUp(options.db, current.session.id)) {
            throw new APIError('FORBIDDEN', { code: STEP_UP_REQUIRED, message: 'Confirme avec ta clé OpenPGP pour faire ce changement.' });
          }
        }),
      }],
      after: [{ matcher: (context) => context.path === '/sign-in/pgp', handler: options.twoFactorAfter }],
    },
    rateLimit: [
      { pathMatcher: (path) => path === '/sign-in/pgp', window: 60, max: 10 },
      { pathMatcher: (path) => path === '/sign-in/pgp/challenge', window: 60, max: 20 },
      { pathMatcher: (path) => path.startsWith('/pgp/step-up'), window: 60, max: 10 },
    ],
  } satisfies BetterAuthPlugin;
}
