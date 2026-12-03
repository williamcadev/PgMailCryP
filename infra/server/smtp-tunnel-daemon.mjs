// SPDX-License-Identifier: Apache-2.0
import { mkdir, readFile, writeFile, rename, rm } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { readSmtpTunnelProfile, applySmtpTunnel, smtpTunnelRuntimeFingerprint } from './smtp-tunnel.mjs';
const readyFile = '/run/pgmailcryp-smtp/ready.json';
const hashProfile = (profile) => createHash('sha256').update(JSON.stringify(profile)).digest('hex');

export async function tunnelHealth(profileFile) {
  const profile = await readSmtpTunnelProfile(profileFile);
  const ready = JSON.parse(await readFile(readyFile, 'utf8'));
  if (ready.profile !== hashProfile(profile) || ready.kernel !== await smtpTunnelRuntimeFingerprint(profile)) throw new Error('SMTP tunnel is not safely configured');
}

export async function serveTunnel(profileFile, keyFile) {
  await mkdir('/run/pgmailcryp-smtp', { recursive: true, mode: 0o700 });
  let stopping = false, pending;
  async function reconcile() {
    try {
      const profile = await readSmtpTunnelProfile(profileFile);
      if (profile.role !== 'origin') throw new Error('The sidecar only supports origin');
      try { await tunnelHealth(profileFile); return; } catch { /* Restore our own policy before reporting readiness. */ }
      await rm(readyFile, { force: true });
      await applySmtpTunnel(profile, keyFile, { applicationNamespace: true });
      const status = { pid: process.pid, profile: hashProfile(profile), kernel: await smtpTunnelRuntimeFingerprint(profile) };
      await writeFile(`${readyFile}.next`, JSON.stringify(status), { mode: 0o600 });
      await rename(`${readyFile}.next`, readyFile);
      console.log('SMTP tunnel safety policy configured');
    } catch {
      await rm(readyFile, { force: true });
      console.error('SMTP tunnel configuration unavailable; readiness withheld');
    }
  }
  pending = reconcile(); await pending;
  const interval = setInterval(() => { if (stopping || pending) return; pending = reconcile().finally(() => { pending = undefined; }); }, 10_000);
  pending = undefined;
  for (const signal of ['SIGTERM', 'SIGINT']) process.once(signal, async () => {
    stopping = true; clearInterval(interval); await pending; await rm(readyFile, { force: true });
    // Never remove the interface, filters or unreachable fallback on exit.
    process.exit(0);
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL((await import('node:fs').then((fs) => { try { return fs.realpathSync(process.argv[1]); } catch { return process.argv[1]; } }))).href) {
  const args = process.argv.slice(2);
  const flag = (name) => { const i = args.indexOf(name); if (i < 0 || !args[i + 1] || args[i + 1].startsWith('--')) throw new Error(`Missing ${name}`); return args[i + 1]; };
  try {
    if (args[0] === 'serve') await serveTunnel(flag('--profile'), flag('--key-file'));
    else if (args[0] === 'health') await tunnelHealth(flag('--profile'));
    else throw new Error('Choose serve or health');
  } catch { console.error('SMTP tunnel is not ready'); process.exitCode = 1; }
}
