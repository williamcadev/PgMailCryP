// SPDX-License-Identifier: Apache-2.0
// Outage, recovery and real decryption, on a DISPOSABLE installation only:
//   1. the bridge (Stalwart → encrypted store) is down when Alice's message arrives;
//   2. Stalwart is killed with the message in its queue (a crash, not a stop);
//   3. both come back; the message must arrive by itself, and Bob's private
//      key must decrypt it with Alice's signature verified.
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

export async function endToEnd({ state, run, wait = 10_000, limit = 60, log = console.log }) {
  const compose = ['compose', '-f', join(state, 'compose.json')];
  const probe = (...args) => run('docker', [...compose, 'exec', '-T', 'app', 'node', 'infra/local/e2e-probe.mjs', ...args], { capture: true });
  const arrived = async (marker) => { try { return JSON.parse((await probe('check', marker)).split('\n').pop()).status === 'decrypted'; } catch { return false; } };
  await run('docker', [...compose, 'stop', 'bridge'], { capture: true });
  const { marker } = JSON.parse((await probe('send')).split('\n').pop());
  log('e2e: message accepted while the bridge is down');
  if (await arrived(marker)) throw new Error('Message stored while the bridge was down: the outage test is not testing anything');
  await run('docker', [...compose, 'kill', 'stalwart'], { capture: true });
  log('e2e: Stalwart killed with the message queued');
  await run('docker', [...compose, 'up', '-d', '--no-build', 'stalwart', 'bridge'], { capture: true });
  for (let attempt = 1; attempt <= limit; attempt++) {
    await delay(wait);
    if (await arrived(marker)) { log(`e2e: delivered after the restart and decrypted with Bob's key (${Math.round((attempt * wait) / 1000)} s)`); return { status: 'verified', seconds: Math.round((attempt * wait) / 1000) }; }
  }
  throw new Error(`Message queued during the outage did not arrive within ${Math.round((limit * wait) / 60000)} minutes of recovery`);
}
