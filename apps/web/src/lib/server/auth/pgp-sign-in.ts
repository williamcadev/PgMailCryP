// SPDX-License-Identifier: Apache-2.0
/**
 * Sign-in with the mailbox's OpenPGP key instead of a password. The browser
 * opens the private key with its passphrase, signs a single-use challenge, and
 * the server checks the signature against the published public key. Neither
 * the passphrase nor the private key ever reaches the server.
 *
 * Elevated accounts still go through TOTP: the two-factor plugin's own
 * after-hook is reused for this path, unchanged.
 */
import * as z from 'zod';
import { and, eq } from 'drizzle-orm';
import type { DrizzleD1Database } from 'drizzle-orm/d1';
import type { BetterAuthPlugin } from 'better-auth';
import { APIError, createAuthEndpoint, createAuthMiddleware } from 'better-auth/api';
import { setSessionCookie } from 'better-auth/cookies';
import * as schema from '@doota/db/schema';
import { readRecipientKey } from '@doota/mail-core/pgp';
import { signInStatement } from '$lib/shared/pgp-proof';
import { challengeValue, verifyKeyProof } from './pgp-proof';

type Db = DrizzleD1Database<typeof schema>;
type AfterHandler = ReturnType<typeof createAuthMiddleware>;

const CHALLENGE_TTL_MS = 5 * 60_000;
const refused = () => new APIError('UNAUTHORIZED', { message: 'Identifiant ou phrase de passe incorrect.' });

/** Published key of the account's own personal mailbox, if any. */
export async function accountPublicKey(db: Db, userId: string, address: string) {
  const row = await db.select({ armored: schema.mailboxPgpKey.publicKeyArmored, fingerprint: schema.mailboxPgpKey.fingerprint })
    .from(schema.mailbox)
    .innerJoin(schema.mailboxAccess, and(eq(schema.mailboxAccess.mailboxId, schema.mailbox.id), eq(schema.mailboxAccess.userId, userId)))
    .innerJoin(schema.mailboxPgpKey, eq(schema.mailboxPgpKey.mailboxId, schema.mailbox.id))
    .where(and(eq(schema.mailbox.address, address), eq(schema.mailbox.isPersonal, true), eq(schema.mailbox.isActive, true)))
    .get();
  if (!row) return null;
  const key = await readRecipientKey(row.armored);
  return key.getFingerprint().toUpperCase() === row.fingerprint ? key : null;
}

export function pgpSignIn(options: { db?: Db; twoFactorAfter: AfterHandler; passwordSignIn: () => boolean }) {
  return {
    id: 'pgp-sign-in',
    endpoints: {
      pgpSignInChallenge: createAuthEndpoint('/sign-in/pgp/challenge', {
        method: 'POST',
        body: z.object({ email: z.string().trim().toLowerCase().max(254) }),
      }, async (ctx) => {
        // Same answer for every address: the challenge reveals nothing.
        const challenge = challengeValue();
        const id = challengeValue(12);
        await ctx.context.internalAdapter.createVerificationValue({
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
        const record = await ctx.context.internalAdapter.consumeVerificationValue(`pgp-sign-in:${ctx.body.challengeId}`);
        if (!record || new Date(record.expiresAt) < new Date()) throw refused();
        let pending: { email: string; challenge: string };
        try { pending = JSON.parse(record.value); } catch { throw refused(); }
        const origin = ctx.request?.headers.get('origin') ?? ctx.headers?.get('origin');
        if (!origin) throw refused();
        const found = await ctx.context.internalAdapter.findUserByEmail(pending.email);
        if (!found?.user) throw refused();
        const key = await accountPublicKey(options.db, found.user.id, pending.email).catch(() => null);
        if (!key) throw refused();
        const statement = signInStatement({ origin, account: pending.email, challenge: pending.challenge });
        if (!await verifyKeyProof(statement, ctx.body.signature, key)) throw refused();
        const session = await ctx.context.internalAdapter.createSession(found.user.id);
        if (!session) throw new APIError('UNAUTHORIZED', { message: 'Session impossible à créer.' });
        await setSessionCookie(ctx, { session, user: found.user });
        return ctx.json({ redirect: false, token: session.token, user: { id: found.user.id } });
      }),
    },
    hooks: {
      before: [{
        // Bundled installations have no passwords: the key is the credential.
        matcher: (context) => context.path === '/sign-in/email' && !options.passwordSignIn(),
        handler: createAuthMiddleware(async () => {
          throw new APIError('FORBIDDEN', { message: 'Connexion par mot de passe désactivée : utilise ton identifiant et ta phrase de passe OpenPGP.' });
        }),
      }],
      after: [{ matcher: (context) => context.path === '/sign-in/pgp', handler: options.twoFactorAfter }],
    },
    rateLimit: [
      { pathMatcher: (path) => path === '/sign-in/pgp', window: 60, max: 10 },
      { pathMatcher: (path) => path === '/sign-in/pgp/challenge', window: 60, max: 20 },
    ],
  } satisfies BetterAuthPlugin;
}
