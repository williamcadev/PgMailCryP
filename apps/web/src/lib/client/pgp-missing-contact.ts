// SPDX-License-Identifier: Apache-2.0
/** The address named by a "compare the key first" send error, if any. */
export function missingContact(message: string): string | null {
  return /^Vérifie d’abord la clé publique de (\S+?)\.$/.exec(message)?.[1] ?? null;
}
export const contactHref = (mailboxId: string, address: string) =>
  `/app/contacts?mailbox=${encodeURIComponent(mailboxId)}&address=${encodeURIComponent(address)}`;
