// SPDX-License-Identifier: Apache-2.0
import { readFile, writeFile, rename, lstat } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import { createServer, connect } from 'node:tls';
import { validateCertificate } from '../../apps/server/src/tls.mjs';
import { validateInternetProfile } from './internet-profile.mjs';
import { validateSmtpTunnel } from './smtp-tunnel.mjs';
import { validateSmtpTransport } from './smtp-transport.mjs';
import { stalwartClient } from '../local/stalwart-config.mjs';

/** `network` is an origin tunnel profile, or the direct SMTP transport. Both
 * share the same TLS, recipient and relay gates on port 25. */
export function inboundPlan(profile, network) {
  profile = validateInternetProfile(profile);
  let address = '0.0.0.0'; // Direct: private container namespace; Docker publishes one host IPv4.
  if (network?.mode === 'direct') {
    validateSmtpTransport(network);
    if (profile.outbound.mode !== 'direct' || !profile.publicIPv4 || profile.publicIPv6) throw new Error('Direct inbound SMTP requires a public IPv4 and no IPv6');
  } else address = tunnelAddress(profile, network);
  return inboundRules(profile, address);
}
function tunnelAddress(profile, input) {
  const tunnel = validateSmtpTunnel(input);
  if (profile.outbound.mode !== 'direct' || tunnel.role !== 'origin' || tunnel.publicIPv4 !== profile.publicIPv4 || profile.publicIPv6) throw new Error('Inbound SMTP requires the matching IPv4 direct tunnel');
  return tunnel.originAddress;
}
function inboundRules(profile, address) {
  return {
    listener: { name: 'pgmailcryp-internet', bind: { [`${address}:25`]: true }, protocol: 'smtp', useTls: true, implicitTls: false },
    auth: { saslMechanisms: { match: { '0': { if: 'local_port == 1587', then: '[plain, login]' } }, else: '[]' }, require: { else: 'local_port != 1025 && local_port != 25' }, mustMatchSender: { else: `authenticated_as != 'pgmailcryp-transport@${profile.domain}'` } },
    mail: { isSenderAllowed: { else: "(local_port != 25 || is_tls) && (!is_empty(authenticated_as) || !key_exists('spam-block', sender_domain))" } },
    rcpt: { allowRelaying: { else: `!is_empty(authenticated_as) || (local_port == 25 && rcpt_domain == '${profile.domain}')` }, maxRecipients: { else: '50' } },
  };
}

/** Validate the actual chain against Node's public trust roots, without sending
 * the certificate's private key or any mail outside the installation host. */
export async function verifyPublicSmtpCertificate(cert, key, hostname) {
  const checked = validateCertificate(cert, key, `https://${hostname}`);
  const sockets = new Set();
  const server = createServer(checked.options, (socket) => { sockets.add(socket); socket.on('close', () => sockets.delete(socket)); socket.end(); });
  server.on('tlsClientError', () => {});
  let client;
  try {
    await new Promise((accept, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', accept); });
    await new Promise((accept, reject) => {
      client = connect({ host: '127.0.0.1', port: server.address().port, servername: hostname, rejectUnauthorized: true, minVersion: 'TLSv1.2' }, accept);
      client.once('error', reject); client.setTimeout(5000, () => client.destroy(new Error('TLS validation timed out')));
    });
    return checked;
  } catch { throw new Error('SMTP requires a currently valid publicly trusted certificate and complete chain'); }
  finally { client?.destroy(); for (const socket of sockets) socket.destroy(); if (server.listening) await new Promise((accept) => server.close(accept)); }
}

/** Configure the receipt gate before exposing a listener. The caller restarts
 * Stalwart afterwards. This does not select outbound routes or publish DNS. */
export async function configureStalwartInbound({ url, credentialFile, profile, tunnel, certFile, keyFile, ingressToken, managedFile, probeHook }) {
  const plan = inboundPlan(profile, tunnel);
  if (typeof ingressToken !== 'string' || ingressToken.length < 32 || typeof probeHook !== 'function') throw new Error('Authenticated recipient gate and live preflight are required');
  const keyInfo = await lstat(keyFile);
  if (!keyInfo.isFile() || keyInfo.mode & 0o077) throw new Error('SMTP TLS key must be a private regular file');
  const cert = await readFile(certFile, 'utf8'), key = await readFile(keyFile, 'utf8');
  const checked = await verifyPublicSmtpCertificate(cert, key, profile.smtpHostname);
  const probe = await probeHook();
  if (probe?.status !== 200 || probe.body?.action !== 'reject' || probe.body?.response?.status !== 550) throw new Error('Live recipient preflight must reject an authenticated foreign recipient');
  if (probe.content?.status !== 200 || !['accept', 'reject'].includes(probe.content.body?.action)) throw new Error('Live content policy preflight must answer an authenticated DATA hook');
  const credentials = JSON.parse(await readFile(credentialFile, 'utf8'));
  const client = stalwartClient(url, credentials.username, credentials.password);
  const domains = (await client('Domain', 'get')).list ?? [];
  if (!domains.some((item) => item.name === profile.domain && item.enable && item.catchAllAddress == null)) throw new Error('Initialize the exact managed domain without a catch-all before enabling receipt');
  let managed;
  try { managed = JSON.parse(await readFile(managedFile, 'utf8')); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  if (managed && (managed.version !== 1 || managed.domain !== profile.domain || managed.smtpHostname !== profile.smtpHostname)) throw new Error('Inbound state belongs to another installation');
  const certificate = { certificate: { '@type': 'Text', value: cert }, privateKey: { '@type': 'Text', secret: key } };
  let certificateId = managed?.certificateId;
  if (certificateId) {
    if (!(await client('Certificate', 'get', { ids: [certificateId] })).list?.length) throw new Error('Managed SMTP certificate is missing; inspect before replacing it');
    await client('Certificate', 'set', { update: { [certificateId]: certificate } });
  } else certificateId = (await client('Certificate', 'set', { create: { managed: certificate } })).created?.managed?.id;
  if (!certificateId) throw new Error('SMTP certificate was not installed');
  // Persist ownership immediately so retries and renewal retain this certificate.
  const next = `${managedFile}.${randomBytes(8).toString('hex')}`;
  await writeFile(next, JSON.stringify({ version: 1, domain: profile.domain, smtpHostname: profile.smtpHostname, certificateId, fingerprint: checked.fingerprint }) + '\n', { flag: 'wx', mode: 0o600 });
  await rename(next, managedFile);
  // RCPT: only existing OpenPGP mailboxes. DATA: the plaintext policy, so an
  // unencrypted message is refused inside the SMTP transaction, never bounced.
  const existing = (await client('MtaHook', 'get')).list ?? [];
  for (const [path, stages, timeout] of [['recipient', { rcpt: true }, 10000], ['content', { data: true }, 30000]]) {
    const hookUrl = `http://127.0.0.1:8787/ingress/stalwart/${path}`;
    const hooks = existing.filter((item) => item.url === hookUrl);
    if (hooks.length > 1) throw new Error(`Ambiguous managed ${path} hooks; inspect before enabling receipt`);
    const hook = { url: hookUrl, enable: { else: 'local_port == 25' }, stages, timeout, maxResponseSize: 8192, tempFailOnError: true, allowInvalidCerts: false, httpAuth: { '@type': 'Bearer', bearerToken: { '@type': 'Value', secret: ingressToken } } };
    await client('MtaHook', 'set', hooks.length ? { update: { [hooks[0].id]: hook } } : { create: { [`managed-${path}`]: hook } });
  }
  for (const [object, settings] of [['SystemSettings', { defaultHostname: profile.smtpHostname, defaultCertificateId: certificateId }], ['MtaStageAuth', plan.auth], ['MtaStageMail', plan.mail], ['MtaStageRcpt', plan.rcpt]]) await client(object, 'set', { update: { singleton: settings } });
  // Only now register the public SMTP listener; private listeners stay intact.
  const listeners = ((await client('NetworkListener', 'get')).list ?? []).filter((item) => item.name === plan.listener.name);
  if (listeners.length > 1) throw new Error('Ambiguous managed SMTP listeners');
  const { name: _name, ...patch } = plan.listener;
  await client('NetworkListener', 'set', listeners.length ? { update: { [listeners[0].id]: patch } } : { create: { managed: plan.listener } });
  const reloaded = await client('Action', 'set', { create: { reload: { '@type': 'ReloadSettings' } } });
  if (Object.keys(reloaded.created?.reload?.warnings ?? {}).length) throw new Error('SMTP configuration has reload warnings; inspect before publishing MX');
  return { status: 'configured-restart-and-internet-tests-required', certificateFingerprint: checked.fingerprint };
}
