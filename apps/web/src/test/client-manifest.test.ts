// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest';
import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildManifest, compareManifests, manifestDigest } from '../../scripts/client-manifest.mjs';

describe('client code manifest', () => {
  it('lists every served file except precompressed copies and detects any change', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'client-'));
    await mkdir(join(dir, '_app/immutable'), { recursive: true });
    await writeFile(join(dir, '_app/immutable/a.js'), 'console.log(1)');
    await writeFile(join(dir, '_app/immutable/a.js.br'), 'x');
    await writeFile(join(dir, 'with space.svg'), '<svg/>');
    const local = await buildManifest(dir);
    expect(Object.keys(local.files).sort()).toEqual(['_app/immutable/a.js', 'with space.svg']);
    expect(local.digest).toBe(manifestDigest(local.files));
    expect(compareManifests(local, local)).toEqual({ same: true, problems: [] });
    const altered = { ...local, files: { ...local.files, '_app/immutable/a.js': '0'.repeat(64) } };
    expect(compareManifests(local, altered).problems).toContain('remote manifest digest does not match its own file list');
    altered.digest = manifestDigest(altered.files);
    expect(compareManifests(local, altered)).toMatchObject({ same: false, problems: ['different: _app/immutable/a.js'] });
  });
});
