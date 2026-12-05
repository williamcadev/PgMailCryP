// SPDX-License-Identifier: Apache-2.0
// A container keeps the image it was created from. After a rebuild under the
// same tag, `up` must recreate it; this finds containers left on an older
// image, so the installer can recreate them and doctor can say so.
import { execFile } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

const exec = (file, args) => new Promise((accept) => execFile(file, args, { maxBuffer: 8 << 20 }, (error, stdout) => accept({ code: error ? (error.code ?? 1) : 0, stdout: String(stdout).trim() })));

/** Services whose running container is not on the image its tag names now. */
export async function imageDrift(state, { run = exec } = {}) {
  const compose = JSON.parse(await readFile(join(state, 'compose.json'), 'utf8'));
  const drift = [];
  for (const [service, spec] of Object.entries(compose.services ?? {})) {
    if (!spec.image) continue;
    const container = (await run('docker', ['compose', '-f', join(state, 'compose.json'), 'ps', '-q', service])).stdout.split('\n')[0];
    if (!container) continue;
    const [running, tagged] = await Promise.all([
      run('docker', ['inspect', '-f', '{{.Image}}', container]),
      run('docker', ['image', 'inspect', '-f', '{{.Id}}', spec.image]),
    ]);
    if (running.code || tagged.code) continue;
    if (running.stdout !== tagged.stdout) drift.push({ service, running: running.stdout.slice(7, 19), tagged: tagged.stdout.slice(7, 19) });
  }
  return drift;
}
