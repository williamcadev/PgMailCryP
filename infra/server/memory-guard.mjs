// SPDX-License-Identifier: Apache-2.0
/**
 * Keep an image build from starving the host. A build that exhausts memory
 * on a host without swap does not get killed: the kernel evicts file pages
 * until the machine stops answering (an upgrade preflight froze one this
 * way). The guard refuses to start without enough available memory and stops
 * the build client, which cancels the BuildKit build, when availability
 * falls under a floor. Linux only: elsewhere it does nothing.
 */
import { readFile } from 'node:fs/promises';

export const BUILD_MIN_MB = Number(process.env.PGMAILCRYP_BUILD_MIN_MB ?? 3000);
export const BUILD_FLOOR_MB = Number(process.env.PGMAILCRYP_BUILD_FLOOR_MB ?? 600);

/** MemAvailable in MiB from /proc/meminfo text, or null. */
export function parseAvailable(text) {
  const match = /^MemAvailable:\s+(\d+)\s+kB$/m.exec(text);
  return match ? Math.floor(Number(match[1]) / 1024) : null;
}

export async function availableMemory(read = () => readFile('/proc/meminfo', 'utf8')) {
  try { return parseAvailable(await read()); } catch { return null; }
}

/** Throws when less than `min` MiB is available before a build. */
export async function requireMemory(min = BUILD_MIN_MB, read) {
  const available = await availableMemory(read);
  if (available !== null && available < min) {
    throw new Error(`Only ${available} MiB of memory available, ${min} MiB needed to build safely; stop other services or add swap (PGMAILCRYP_BUILD_MIN_MB overrides)`);
  }
  return available;
}

/**
 * Watch `child` while it runs; stop it when available memory drops under
 * `floor` MiB. Returns { stop, reason }: call stop() once the child exits;
 * reason() names the cause when the guard stopped it.
 */
export function guardMemory(child, { floor = BUILD_FLOOR_MB, interval = 1000, read, log = console.error } = {}) {
  let reason = null, killer;
  const timer = setInterval(async () => {
    if (reason) return;
    const available = await availableMemory(read);
    if (available === null || available >= floor) return;
    reason = `stopped: only ${available} MiB of memory left (floor ${floor} MiB)`;
    log(`memory guard: ${reason}`);
    child.kill('SIGTERM');
    killer = setTimeout(() => child.kill('SIGKILL'), 10_000);
    killer.unref?.();
  }, interval);
  timer.unref?.();
  return { stop: () => { clearInterval(timer); clearTimeout(killer); }, reason: () => reason };
}
