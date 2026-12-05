// SPDX-License-Identifier: Apache-2.0
/**
 * KV as Better Auth secondary storage — a fast read cache in front of the
 * durable database.
 *
 * The database stays the source of truth: `session.storeSessionInDatabase` and
 * `verification.storeInDatabase` make Better Auth write sessions and
 * verification values to both stores. Reads hit KV first and fall back to the
 * database on a miss, so this is a cache, never the authority.
 *
 * Better Auth 1.7 requires atomic `getAndDelete` (single-use consumption) and
 * `increment` (rate-limit counters). The native installation's SQLite KV
 * provides both inside a transaction. Cloudflare KV has neither: emulating
 * them with get-then-delete would let a single-use value be consumed twice, so
 * a KV without them gets no secondary storage at all (database-only mode).
 */

const KV_MIN_TTL_SECONDS = 60; // Cloudflare KV rejects a shorter expirationTtl.

type AtomicKv = KVNamespace & {
  getAndDelete(key: string): Promise<string | null>;
  increment(key: string, ttl: number): Promise<number>;
};

function hasAtomicOps(kv: KVNamespace): kv is AtomicKv {
  const candidate = kv as Partial<AtomicKv>;
  return (
    typeof candidate.getAndDelete === "function" &&
    typeof candidate.increment === "function"
  );
}

export function kvSecondaryStorage(kv: KVNamespace) {
  if (!hasAtomicOps(kv)) return undefined;
  return {
    get: (key: string) => kv.get(key),
    getAndDelete: (key: string) => kv.getAndDelete(key),
    increment: (key: string, ttl: number) => kv.increment(key, ttl),
    set: async (key: string, value: string, ttl?: number) => {
      await kv.put(
        key,
        value,
        // ttl is in seconds. Absent/zero → no expiry; otherwise floor at the
        // 60s minimum so a short throttle window doesn't get rejected.
        ttl && ttl > 0
          ? { expirationTtl: Math.max(ttl, KV_MIN_TTL_SECONDS) }
          : undefined,
      );
    },
    delete: (key: string) => kv.delete(key),
  };
}
