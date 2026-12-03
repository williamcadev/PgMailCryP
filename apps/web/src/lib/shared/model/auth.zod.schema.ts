// SPDX-License-Identifier: Apache-2.0
import { z } from 'zod';
import { Email, Password } from './utils.zod.schema';

export const loginSchema = z.object({
	email: Email,
	password: Password
});

// Bootstrap: the first user is the external super-admin. Their login email is
// their external address, so there is no separate recovery email to collect.
export const registerSchema = z.object({
	email: Email,
	password: Password,
	name: z
		.string()
		.min(2, 'Name must be at least 2 characters long')
		.max(30, 'Name must be at most 30 characters long')
});

// The /setup wizard carries the one-time SETUP_TOKEN so the server can gate
// genesis on deploy access (token) in addition to userCount === 0.
export const setupSchema = registerSchema.extend({
	setupToken: z.string().min(1, 'Setup token is required'),
	mailboxLocalPart: z.string().regex(/^(?!.*\.\.)[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/, 'Adresse locale invalide').optional()
});

// Bundled PgMailCryP accounts have no email login: the server draws a random
// identifier (also the mailbox local part) and the person chooses only a pseudo.
// No email recovery exists, so the password floor is higher than Doota's.
export const Pseudo = z
	.string()
	.trim()
	.min(1, 'Choisis un pseudo.')
	.max(40, 'Le pseudo fait au plus 40 caractères.')
	.refine((value) => !/[\p{Cc}\p{Cf}<>"@\\]/u.test(value), 'Le pseudo ne peut pas contenir < > " @ \\ ni de caractère de contrôle.');
export const AccountPassword = z
	.string()
	.min(12, 'Le mot de passe fait au moins 12 caractères.')
	.max(128, 'Le mot de passe fait au plus 128 caractères.');
/** Bundled accounts have no password: the browser generates an OpenPGP key and signs with it. */
const Invitation = z.string().trim().min(1, 'Code d’invitation requis.').max(64, 'Code d’invitation invalide.');
export const bundledReserveSchema = z.union([
  z.object({ name: Pseudo, setupToken: z.string().min(1, 'Jeton de configuration requis.').max(256), invitation: z.undefined().optional() }),
  z.object({ name: Pseudo, invitation: Invitation, setupToken: z.undefined().optional() }),
]);
export const bundledCompleteSchema = z.object({
  reservation: z.string().min(8).max(64),
  publicKeyArmored: z.string().min(1).max(200_000),
  signature: z.string().min(1).max(10_000),
});

export const recoveryEmailSchema = z.object({
	recoveryEmail: Email
});

export type LoginData = z.infer<typeof loginSchema>;
export type RegisterData = z.infer<typeof registerSchema>;
