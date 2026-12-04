// SPDX-License-Identifier: Apache-2.0
/**
 * What this tab can say about the code it is running: the published
 * fingerprint (/pgmailcryp-client.json), whether every script and style it
 * loaded matches that list, and whether the fingerprint changed since this
 * device last saw it.
 *
 * Limit, said plainly in the interface: a server that wants to deceive can
 * serve false code together with a false list. The fingerprint is only
 * worth something when compared with one rebuilt independently from the
 * published source (scripts/client-manifest.mjs compare).
 */
const SEEN = 'pgmailcryp:client-digest';

export type ClientIntegrity = {
  digest: string | null; checked: number; mismatched: string[];
  previous: { digest: string; seenAt: string } | null; changed: boolean;
};

async function sha256(bytes: ArrayBuffer) {
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function checkClientIntegrity(storage: Storage | null = typeof localStorage === 'undefined' ? null : localStorage): Promise<ClientIntegrity> {
  const response = await fetch('/pgmailcryp-client.json', { cache: 'no-store', credentials: 'omit' }).catch(() => null);
  if (!response?.ok) return { digest: null, checked: 0, mismatched: [], previous: null, changed: false };
  const manifest = await response.json() as { digest: string; files: Record<string, string> };
  const loaded = new Set<string>();
  for (const entry of performance.getEntriesByType('resource') as PerformanceResourceTiming[]) {
    const url = new URL(entry.name);
    if (url.origin === location.origin && /\.(?:js|css|wasm)$/.test(url.pathname)) loaded.add(url.pathname.slice(1));
  }
  for (const script of document.querySelectorAll<HTMLScriptElement>('script[src]')) {
    const url = new URL(script.src, location.href);
    if (url.origin === location.origin) loaded.add(url.pathname.slice(1));
  }
  const mismatched: string[] = [];
  let checked = 0;
  for (const path of [...loaded].slice(0, 400)) {
    const expected = manifest.files[path];
    if (!expected) { mismatched.push(path); continue; }
    // Immutable assets come from the HTTP cache: the same bytes the page ran.
    const body = await fetch(`/${path}`, { cache: 'force-cache', credentials: 'omit' }).then((r) => r.ok ? r.arrayBuffer() : null).catch(() => null);
    if (!body || await sha256(body) !== expected) mismatched.push(path);
    else checked++;
  }
  let previous: ClientIntegrity['previous'] = null;
  try { previous = JSON.parse(storage?.getItem(SEEN) ?? 'null'); } catch { previous = null; }
  const changed = !!previous && previous.digest !== manifest.digest;
  return { digest: manifest.digest, checked, mismatched, previous, changed };
}

/** Remember the fingerprint the person has acknowledged on this device. */
export function acknowledgeClientDigest(digest: string, storage: Storage = localStorage) {
  storage.setItem(SEEN, JSON.stringify({ digest, seenAt: new Date().toISOString() }));
}
