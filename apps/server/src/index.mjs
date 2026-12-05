// SPDX-License-Identifier: Apache-2.0
import { chmod, readFile, rm } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { createPlatform } from './platform.mjs';
import { loadTls } from './tls.mjs';
import { createListeners } from './listeners.mjs';
import { createSmtpEmailSender, createStalwartTransport } from './email-sender.mjs';

const state = resolve(process.env.PGMAILCRYP_STATE ?? '/runtime');
const workspace = fileURLToPath(new URL('../../../', import.meta.url));
const secrets = JSON.parse(await readFile(join(state, 'secrets.json'), 'utf8'));
const installation = JSON.parse(await readFile(join(state, 'installation.json'), 'utf8'));
if (!installation.domain || !installation.origin) throw new Error('Installation metadata is incomplete');
if (installation.runtime !== 'node') throw new Error('This installation requires a verified migration before using the native runtime');
const tls = await loadTls(state, installation);
const variables = {
  ORIGINS: installation.origin, SETUP_TOKEN: secrets.SETUP_TOKEN, PGMAILCRYP_INSTALL_MODE: installation.mode,
  PGMAILCRYP_DOMAIN: installation.domain, PGP_LOCAL_DELIVERY: 'smtp',
  PGP_SMTP_RELAY_URL: 'http://127.0.0.1:8788/send', LOG_LEVEL: 'warn',
  PGMAILCRYP_TLS_MODE: installation.tls?.mode ?? 'disabled',
  PGMAILCRYP_WEB_ACCESS: installation.webAccess?.mode ?? 'local',
  // Closed unless the installer recorded an explicit opening.
  PGMAILCRYP_REGISTRATION: installation.registration === 'open' ? 'open' : 'closed',
  // Received mail per mailbox, in MiB; 0 means no limit. Set by the installer.
  PGMAILCRYP_MAILBOX_QUOTA_MB: String(installation.mailboxQuotaMb ?? 2048),
};
// SvelteKit explicit env variables are initialized from process.env by adapter-node.
for (const [key, value] of Object.entries({ ...secrets, ...variables })) process.env[key] = String(value);
process.env.ORIGIN = installation.origin;
process.env.BODY_SIZE_LIMIT = '16M';
// Transactional mail (invitations, resets, notifications) goes through the
// bundled Stalwart submission listener, sharing the app's network namespace.
// Without the transport secret, keep the explicit "not configured" sender.
const smtpTransport = secrets.SMTP_RELAY_PASSWORD ? createStalwartTransport({ port: Number(process.env.PGMAILCRYP_SUBMISSION_PORT ?? 1587), user: `pgmailcryp-transport@${installation.domain}`, password: secrets.SMTP_RELAY_PASSWORD, name: `pgmailcryp.${installation.domain}` }) : null;
if (!smtpTransport) console.warn('Transactional SMTP secret missing; invitations and resets cannot be sent');
const emailSender = smtpTransport ? createSmtpEmailSender({ transport: smtpTransport, domain: installation.domain,
  allowedRecipientDomains: installation.mode === 'isolated-local-test' ? [installation.domain] : undefined }) : undefined;
const platform = createPlatform({ directory: join(state, 'native'), migrations: process.env.PGMAILCRYP_MIGRATIONS ?? join(workspace, 'drizzle'), secrets, variables, emailSender, bundled: !!installation.mode });
Object.defineProperty(globalThis, Symbol.for('pgmailcryp.platform'), { value: () => platform.requestPlatform() });
const { jobHandlers } = await import('../dist/jobs.mjs');
const handlers = jobHandlers(platform.env);
const { handler } = await import(pathToFileURL(process.env.PGMAILCRYP_WEB_BUILD ?? join(workspace, 'apps/web/build-node/handler.js')).href);
let draining = false, sweeping = false;
const active = new Set();
const track = (promise) => { const task = Promise.resolve(promise).catch(() => { console.error('Native maintenance task failed; durable jobs retained'); }).finally(() => active.delete(task)); active.add(task); };
const jobs = setInterval(() => { if (draining) return; draining = true; track((async () => { try { await platform.outbound.drain(handlers.outbound); await platform.inbound.drain(handlers.inbound); await platform.webhook.drain(handlers.webhook); } finally { draining = false; } })()); }, 1000);
// WKD: rewrite the public-key tree when a key is published, rotated or revoked.
let wkdSeen = null, exporting = false;
const wkdRoot = join(state, 'wkd');
const exportWkd = () => {
  if (!installation.wkd?.enabled || exporting) return;
  exporting = true;
  track((async () => {
    try {
      const version = await handlers.wkdVersion();
      if (version === wkdSeen) return;
      const { publishTree } = await import('../../../infra/server/wkd.mjs');
      await publishTree(wkdRoot, await handlers.wkdFiles(installation.domain));
      wkdSeen = version;
    } finally { exporting = false; }
  })());
};
exportWkd();
const wkdTimer = setInterval(exportWkd, 30_000);
const cron = setInterval(() => { if (sweeping) return; sweeping = true; track(Promise.resolve().then(handlers.sweep).finally(() => { sweeping = false; })); }, 30_000);
const listeners = createListeners(handler, { tls, webAccess: installation.webAccess, hsts: installation.tls?.mode === 'provided', trustLoopbackProxy: process.env.PGMAILCRYP_TRUST_LOOPBACK_PROXY === '1' });
listeners.http.listen(Number(process.env.PORT ?? 8787), process.env.HOST ?? '127.0.0.1', () => console.log('PgMailCryP internal HTTP ready'));
if (listeners.https) listeners.https.listen(Number(process.env.TLS_PORT ?? 8443), process.env.HOST ?? '127.0.0.1', () => console.log('PgMailCryP HTTPS ready'));
if (listeners.onion) {
  const socket = process.env.PGMAILCRYP_ONION_SOCKET ?? '/run/pgmailcryp-web/web.sock';
  await rm(socket, { force: true }); // Left behind by an abrupt stop.
  await new Promise((accept, reject) => { listeners.onion.once('error', reject); listeners.onion.listen(socket, accept); });
  // Its private volume is mounted only here and, read-only, in the Tor container.
  await chmod(socket, 0o666);
  console.log('PgMailCryP onion socket ready');
}
let stopping = false;
for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => {
  if (stopping) return; stopping = true;
  clearInterval(jobs); clearInterval(cron); clearInterval(wkdTimer);
  const deadline = setTimeout(() => process.exit(1), 25_000); deadline.unref();
  Promise.all(listeners.all.map((server) => new Promise((accept) => { server.close(accept); server.closeIdleConnections(); }))).then(async () => { await Promise.allSettled([...active]); await platform.close(); smtpTransport?.close(); clearTimeout(deadline); });
});
