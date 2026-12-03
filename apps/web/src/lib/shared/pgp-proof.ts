// SPDX-License-Identifier: Apache-2.0
/**
 * Texts signed with the mailbox's OpenPGP key to prove possession of it. The
 * origin is the browser's own: the server checks it against the request's
 * Origin header, so a look-alike site cannot relay a challenge it obtained.
 */
export const SIGN_IN_PURPOSE = 'PgMailCryP sign-in v1';
export const ACCOUNT_PURPOSE = 'PgMailCryP account v1';

export function signInStatement(value: { origin: string; account: string; challenge: string }): string {
  return [SIGN_IN_PURPOSE, `origin: ${value.origin}`, `account: ${value.account}`, `challenge: ${value.challenge}`, ''].join('\n');
}

export function accountStatement(value: { origin: string; account: string; challenge: string; fingerprint: string }): string {
  return [ACCOUNT_PURPOSE, `origin: ${value.origin}`, `account: ${value.account}`, `fingerprint: ${value.fingerprint}`, `challenge: ${value.challenge}`, ''].join('\n');
}
