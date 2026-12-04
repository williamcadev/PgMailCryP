// SPDX-License-Identifier: Apache-2.0
/**
 * Fingerprint of the code a browser receives.
 *
 *   node scripts/client-manifest.mjs build CLIENT_DIR
 *       writes CLIENT_DIR/pgmailcryp-client.json after `vite build`
 *   node scripts/client-manifest.mjs compare CLIENT_DIR REMOTE
 *       REMOTE: a manifest file or URL fetched from the running server (for an
 *       onion address: torsocks curl -o remote.json http://ADDRESS.onion/pgmailcryp-client.json)
 *
 * The digest is the SHA-256 of `sha256sum`-style lines, sorted by path, so it
 * can be recomputed without this script:
 *   cd CLIENT_DIR && find . -type f ! -name '*.br' ! -name '*.gz' ! -name pgmailcryp-client.json -print0 \
 *     | sed -z 's|^\./||' | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum
 * A server that wanted to deceive could also serve a false manifest: the
 * digest has value only when compared with one built independently from the
 * published source.
 */
import { createHash } from 'node:crypto';
import { readdir, readFile, writeFile } from 'node:fs/promises';
import { join, relative, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { realpathSync } from 'node:fs';

export const MANIFEST = 'pgmailcryp-client.json';
/** @param {string} name */
const skip = (name) => name.endsWith('.br') || name.endsWith('.gz') || name === MANIFEST;

/** @param {string} root @param {string} [folder] @param {string[]} [out] @returns {Promise<string[]>} */
async function walk(root, folder = root, out = []) {
  for (const entry of await readdir(folder, { withFileTypes: true })) {
    const path = join(folder, entry.name);
    if (entry.isDirectory()) await walk(root, path, out);
    else if (entry.isFile() && !skip(entry.name)) out.push(relative(root, path).split(sep).join('/'));
  }
  return out;
}

/** @typedef {{ version: number, digest: string, files: Record<string, string> }} Manifest */

/** @param {Record<string, string>} files */
export function manifestDigest(files) {
  const lines = Object.keys(files).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)).map((path) => `${files[path]}  ${path}\n`).join('');
  return createHash('sha256').update(lines).digest('hex');
}

/** @param {string} directory @returns {Promise<Manifest>} */
export async function buildManifest(directory) {
  const root = resolve(directory);
  /** @type {Record<string, string>} */
  const files = {};
  for (const path of (await walk(root)).sort()) files[path] = createHash('sha256').update(await readFile(join(root, path))).digest('hex');
  return { version: 1, digest: manifestDigest(files), files };
}

/** @param {Manifest} local @param {Manifest} remote */
export function compareManifests(local, remote) {
  const problems = [];
  if (manifestDigest(remote.files ?? {}) !== remote.digest) problems.push('remote manifest digest does not match its own file list');
  for (const [path, hash] of Object.entries(remote.files ?? {})) {
    if (!(path in local.files)) problems.push(`only on the server: ${path}`);
    else if (local.files[path] !== hash) problems.push(`different: ${path}`);
  }
  for (const path of Object.keys(local.files)) if (!(path in (remote.files ?? {}))) problems.push(`missing on the server: ${path}`);
  return { same: problems.length === 0 && local.digest === remote.digest, problems };
}

const main = (() => { try { return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href; } catch { return false; } })();
if (main) {
  const [command, directory, remote] = process.argv.slice(2);
  if (command === 'build' && directory) {
    const manifest = await buildManifest(directory);
    await writeFile(join(directory, MANIFEST), JSON.stringify(manifest, null, 1) + '\n');
    console.log(`client code ${manifest.digest} (${Object.keys(manifest.files).length} files)`);
  } else if (command === 'compare' && directory && remote) {
    const local = await buildManifest(directory);
    const text = /^https?:\/\//.test(remote) ? await (await fetch(remote, { cache: 'no-store' })).text() : await readFile(remote, 'utf8');
    const result = compareManifests(local, JSON.parse(text));
    console.log(result.same ? `identical: ${local.digest}` : `DIFFERENT\n${result.problems.slice(0, 50).join('\n')}`);
    process.exit(result.same ? 0 : 1);
  } else {
    console.error('Usage: client-manifest.mjs build CLIENT_DIR | compare CLIENT_DIR MANIFEST_FILE_OR_URL');
    process.exit(2);
  }
}
