// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { imageDrift } from './image-drift.mjs';

test('reports only containers left on an older image', async () => {
  const state = await mkdtemp(join(tmpdir(), 'drift-'));
  await writeFile(join(state, 'compose.json'), JSON.stringify({ services: { app: { image: 'p:local' }, tor: { image: 'p:tor' }, network: {}, idle: { image: 'p:idle' } } }));
  const images = { 'c-app': 'sha256:aaaaaaaaaaaaaaaa', 'c-tor': 'sha256:bbbbbbbbbbbbbbbb', 'p:local': 'sha256:aaaaaaaaaaaaaaaa', 'p:tor': 'sha256:cccccccccccccccc' };
  const run = async (_file, args) => {
    if (args.includes('ps')) { const service = args.at(-1); return { code: 0, stdout: service === 'idle' ? '' : `c-${service}` }; }
    return { code: 0, stdout: images[args.at(-1)] ?? '' };
  };
  assert.deepEqual(await imageDrift(state, { run }), [{ service: 'tor', running: 'bbbbbbbbbbbb', tagged: 'cccccccccccc' }]);
});
