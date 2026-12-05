// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { endToEnd } from './e2e-check.mjs';

function fake({ earlyArrival = false, arrivesAfter = 2 } = {}) {
  const steps = []; let checks = 0, restarted = false;
  const run = async (_cmd, args) => {
    const action = args.slice(3).join(' ');
    steps.push(action.startsWith('exec') ? args.slice(-2).join(' ') : action);
    if (action.includes('e2e-probe.mjs send')) return '{"marker":"' + 'a'.repeat(24) + '"}';
    if (action.includes('e2e-probe.mjs check')) {
      checks++;
      if (earlyArrival || (restarted && checks > arrivesAfter)) return '{"status":"decrypted"}';
      throw new Error('exit 3');
    }
    if (action.startsWith('up')) restarted = true;
    return '';
  };
  return { run, steps };
}

test('outage, crash and recovery in order, then decryption', async () => {
  const { run, steps } = fake();
  const result = await endToEnd({ state: '/s', run, wait: 1, log: () => {} });
  assert.equal(result.status, 'verified');
  assert.deepEqual(steps.slice(0, 5), ['stop bridge', 'infra/local/e2e-probe.mjs send', `check ${'a'.repeat(24)}`, 'kill stalwart', 'up -d --no-build stalwart bridge']);
});

test('a message stored during the outage means the test proves nothing', async () => {
  await assert.rejects(endToEnd({ state: '/s', run: fake({ earlyArrival: true }).run, wait: 1, log: () => {} }), /not testing anything/);
});

test('no delivery after recovery fails', async () => {
  await assert.rejects(endToEnd({ state: '/s', run: fake({ arrivesAfter: 99 }).run, wait: 1, limit: 3, log: () => {} }), /did not arrive/);
});
