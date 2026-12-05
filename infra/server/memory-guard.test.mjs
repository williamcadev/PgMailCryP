// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';
import { guardMemory, parseAvailable, requireMemory } from './memory-guard.mjs';

const meminfo = (mb) => `MemTotal:       10115972 kB\nMemFree:          141312 kB\nMemAvailable:   ${mb * 1024} kB\n`;

test('reads MemAvailable in MiB', () => {
  assert.equal(parseAvailable(meminfo(5192)), 5192);
  assert.equal(parseAvailable('MemTotal: 1 kB\n'), null);
});

test('refuses to build without enough memory, ignores hosts without /proc', async () => {
  await assert.rejects(requireMemory(3000, async () => meminfo(1200)), /1200 MiB of memory available, 3000 MiB needed/);
  assert.equal(await requireMemory(3000, async () => meminfo(5000)), 5000);
  assert.equal(await requireMemory(3000, async () => { throw new Error('ENOENT'); }), null);
});

test('stops the build when memory falls under the floor', async () => {
  let available = 4000;
  const child = Object.assign(new EventEmitter(), { signals: [], kill(signal) { this.signals.push(signal); } });
  const watch = guardMemory(child, { floor: 600, interval: 5, read: async () => meminfo(available), log: () => {} });
  await delay(30);
  assert.deepEqual(child.signals, []);
  available = 400;
  await delay(30);
  watch.stop();
  assert.deepEqual(child.signals, ['SIGTERM']);
  assert.match(watch.reason(), /only 400 MiB/);
});
