// SPDX-License-Identifier: Apache-2.0
/**
 * Texts signed with the mailbox's OpenPGP key to prove possession of it. The
 * origin is the browser's own: the server checks it against the request's
 * Origin header, so a look-alike site cannot relay a challenge it obtained.
 */
export const SIGN_IN_PURPOSE = 'PgMailCryP sign-in v1';
export const ACCOUNT_PURPOSE = 'PgMailCryP account v1';
export const STEP_UP_PURPOSE = 'PgMailCryP confirm v1';
export const KEY_CHANGE_PURPOSE = 'PgMailCryP key change v1';

export function signInStatement(value: { origin: string; account: string; challenge: string }): string {
  return [SIGN_IN_PURPOSE, `origin: ${value.origin}`, `account: ${value.account}`, `challenge: ${value.challenge}`, ''].join('\n');
}

export function accountStatement(value: { origin: string; account: string; challenge: string; fingerprint: string }): string {
  return [ACCOUNT_PURPOSE, `origin: ${value.origin}`, `account: ${value.account}`, `fingerprint: ${value.fingerprint}`, `challenge: ${value.challenge}`, ''].join('\n');
}

/** Fresh proof of key possession before a sensitive account change. Bound to
 * the session, so a proof made in one browser cannot unlock another one. */
export function stepUpStatement(value: { origin: string; account: string; session: string; challenge: string }): string {
  return [STEP_UP_PURPOSE, `origin: ${value.origin}`, `account: ${value.account}`, `session: ${value.session}`, `challenge: ${value.challenge}`, ''].join('\n');
}

export type KeyChangeKind = 'rotate' | 'replace';

/** Signed by the current key (and, for a replacement, by the new key too):
 * names the exact published key that will follow. */
export function keyChangeStatement(value: { origin: string; account: string; kind: KeyChangeKind; from: string; to: string; challenge: string }): string {
  return [KEY_CHANGE_PURPOSE, `origin: ${value.origin}`, `account: ${value.account}`, `kind: ${value.kind}`, `from: ${value.from}`, `to: ${value.to}`, `challenge: ${value.challenge}`, ''].join('\n');
}
