import adapter from "@sveltejs/adapter-cloudflare";
import nodeAdapter from '@sveltejs/adapter-node';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Build name from the source itself, not the build time (SvelteKit's default),
 * so two builds of the same source give the same client code and the same
 * /pgmailcryp-client.json digest: an independent build can be compared.
 */
function sourceVersion() {
  const root = fileURLToPath(new URL('../..', import.meta.url));
  const hash = createHash('sha256');
  const visit = (path) => {
    let info;
    try { info = statSync(path); } catch { return; }
    if (info.isDirectory()) { for (const name of readdirSync(path).sort()) if (name !== 'node_modules' && !name.startsWith('.')) visit(join(path, name)); return; }
    hash.update(relative(root, path).split('\\').join('/')).update('\0').update(readFileSync(path)).update('\0');
  };
  for (const part of ['pnpm-lock.yaml', 'apps/web/package.json', 'apps/web/svelte.config.js', 'apps/web/vite.config.ts', 'apps/web/src', 'apps/web/static', 'packages']) visit(join(root, part));
  return hash.digest('hex').slice(0, 16);
}

/** @type {import('@sveltejs/kit').Config} */
const config = {
  kit: {
    adapter: process.env.PGMAILCRYP_BUILD_TARGET === 'node' ? nodeAdapter({ out: 'build-node' }) : adapter(),
      experimental: {
        explicitEnvironmentVariables: true,
        remoteFunctions: true,
    },
    // Poll for a new build every 60s so `updated` flips true after a deploy and
    // the "Update ready — Restart" prompt appears (components/app/update-notifier).
    version: {
      name: process.env.PGMAILCRYP_VERSION || sourceVersion(),
      pollInterval: 60000,
    },
    // Only this server's own scripts run: no inline script without a
    // SvelteKit nonce/hash, no eval (WebAssembly only, for Argon2), no plugin,
    // no foreign base or form target. Served code is listed with its SHA-256 in
    // /pgmailcryp-client.json (scripts/client-manifest.mjs).
    csp: {
      mode: 'auto',
      directives: {
        'script-src': ['self', 'wasm-unsafe-eval'],
        'worker-src': ['self', 'blob:'],
        'object-src': ['none'],
        'base-uri': ['self'],
        'form-action': ['self'],
      },
    },
  },
  compilerOptions: {
    experimental: {
      async: true,
    },
  },
};

export default config;
