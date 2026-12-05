// SPDX-License-Identifier: Apache-2.0
import { spawn } from 'node:child_process';
import { access, mkdir, readFile, writeFile, unlink, chmod } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import { createInterface } from 'node:readline/promises';
import { networkInterfaces } from 'node:os';
import { resolve, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { backup } from '../server/maintenance.mjs';
import { validateSmtpTunnel } from '../server/smtp-tunnel.mjs';
import { probeOutbound, readBanner } from '../server/smtp-probe.mjs';
import { askSmtpTransport, ensureOriginKey, resolveSmtpTransport, smtpModes, vpsBundle, vpsProfiles, writeVpsBundle } from '../server/smtp-transport.mjs';
import { applyReceipt, disableReceipt, planReceipt, readReceipt, receiptRuntime, saveReceipt } from '../server/smtp-receive.mjs';
import { applySend, checkBeforeSend, dnsFile, readSend, saveSend, sendModes } from '../server/smtp-send.mjs';
import { verifyOnion } from '../server/tor.mjs';
import { guardMemory, requireMemory } from '../server/memory-guard.mjs';
import { imageDrift } from '../server/image-drift.mjs';
import { renderLocalInstall } from './render.mjs';
import { bootstrapStalwart, configureStalwart, stalwartClient } from './stalwart-config.mjs';

const flags = process.argv.slice(2);
const value = (name) => { const index = flags.indexOf(name); return index < 0 ? undefined : flags[index + 1]; };
if (!value('--domain')) throw new Error('Usage: node infra/local/install.mjs --domain YOUR_DOMAIN [--state DIRECTORY] [--port 18787] [--smtp-mode local|direct|vps] [--web-access tor] [--registration open|closed] [--mailbox-quota-mb 2048] [--volume-dir DIRECTORY]');
const state = resolve(value('--state') ?? '.pgmailcryp-local');
const previous = await readFile(join(state, 'installation.json'), 'utf8').then(JSON.parse).catch((error) => { if (error.code === 'ENOENT') return undefined; throw error; });
if (flags.includes('--web-access') && value('--web-access') !== 'tor') throw new Error('Choose --web-access tor, or use --vpn-cidrs for VPN access');
const tor = flags.includes('--web-access') || (previous?.webAccess?.mode === 'tor-only');
if (tor && ['--https', '--origin', '--tls-cert', '--tls-key', '--renew-local-tls', '--vpn-cidrs'].some((name) => flags.includes(name))) throw new Error('Tor web access has its own onion address: remove the HTTPS, origin and VPN options');
if (tor && (value('--runtime') ?? previous?.runtime ?? (previous ? 'wrangler' : 'node')) !== 'node') throw new Error('Tor web access requires the native runtime');
const movingToTor = Boolean(tor && previous && previous.webAccess?.mode !== 'tor-only');
let smtpTunnel = value('--smtp-tunnel-profile') ? validateSmtpTunnel(JSON.parse(await readFile(value('--smtp-tunnel-profile'), 'utf8'))) : undefined;
let requested, vps, edge;
if (flags.includes('--smtp-mode')) {
  const mode = value('--smtp-mode');
  if (!smtpModes.includes(mode)) throw new Error('Choose --smtp-mode local, direct or vps');
  requested = { mode, ...(mode === 'direct' && value('--smtp-bind') ? { bindIPv4: value('--smtp-bind') } : {}) };
  if (mode === 'vps' && value('--vps-ip')) vps = { publicIPv4: value('--vps-ip'), publicInterface: value('--vps-interface'), vpsPublicKey: value('--vps-public-key') };
} else if (!previous && !smtpTunnel && process.stdin.isTTY && process.stdout.isTTY) {
  // Scripts and CI keep the isolated local mode unless they choose explicitly.
  const terminal = createInterface({ input: process.stdin, output: process.stdout });
  const defaultBind = Object.entries(networkInterfaces()).filter(([name]) => /^(en|eth|wl)/.test(name)).flatMap(([, addresses]) => addresses).find((item) => item.family === 'IPv4' && !item.internal)?.address;
  try { const { vps: answers, ...choice } = await askSmtpTransport({ ask: (text) => terminal.question(text), say: console.log, probe: probeOutbound, defaultBind }); requested = choice; vps = answers; }
  finally { terminal.close(); }
}
if (!vps && flags.some((name) => name.startsWith('--vps-') && name !== '--vps-ssh-port')) {
  if (!value('--vps-ip') || requested?.mode !== 'vps') throw new Error('VPS settings require --smtp-mode vps and --vps-ip');
}
if (vps && smtpTunnel) throw new Error('Use either --smtp-tunnel-profile or the --vps-* settings');
const requestedMode = requested?.mode ?? (smtpTunnel ? 'vps' : undefined);
const hasHttps = tor || flags.includes('--https') || (value('--tls-cert') && value('--tls-key'));
if (!previous && ['direct', 'vps'].includes(requestedMode) && !hasHttps) {
  throw new Error('Internet SMTP requires HTTPS from the first installation: add --web-access tor, --https (test) or --origin, --tls-cert and --tls-key; see docs/https.md');
}
const sshPort = Number(value('--vps-ssh-port') ?? 22);
if (vps) {
  // Validate every answer before creating the state directory or a key.
  await vpsBundle(vpsProfiles({ ...vps, originPublicKey: Buffer.alloc(32, 1).toString('base64') }).edge, { sshPort });
  await mkdir(state, { recursive: true, mode: 0o700 });
  const profiles = vpsProfiles({ ...vps, originPublicKey: await ensureOriginKey(state) });
  smtpTunnel = profiles.origin; edge = profiles.edge;
}
const network = resolveSmtpTransport({ requested, smtpTunnel, previous });
const installed = resolveSmtpTransport({ previous });
const networkChanged = JSON.stringify(installed) !== JSON.stringify(network);
if (networkChanged && network.smtpTransport.mode === 'direct') {
  const bind = network.smtpTransport.bindIPv4;
  if (!Object.values(networkInterfaces()).flat().some((item) => item.family === 'IPv4' && !item.internal && item.address === bind)) throw new Error(`${bind} is not an address of this server`);
  // Check before any backup, outage or configuration change.
  if (installed.smtpTransport.mode !== 'direct') {
    const { reason } = await readBanner({ host: bind, port: 25, timeout: 3000 });
    if (reason !== 'ECONNREFUSED') throw new Error(`Port 25 is already used or filtered on ${bind}; existing service retained`);
  }
  const { status } = await probeOutbound();
  if (status !== 'open') throw new Error(status === 'filtered' ? 'Outgoing port 25 is blocked on this connection: direct SMTP cannot deliver mail. Choose --smtp-mode vps' : 'Outgoing port 25 could not be verified; check Internet access and retry');
}
const receiveFlag = flags.includes('--smtp-receive') ? value('--smtp-receive') : undefined;
if (flags.includes('--smtp-receive') && !['on', 'off'].includes(receiveFlag)) throw new Error('Choose --smtp-receive on or off');
const savedReceipt = await readReceipt(state);
const receiptFiles = ['--internet-profile', '--smtp-cert', '--smtp-key'].some((name) => flags.includes(name));
if (receiptFiles && receiveFlag !== 'on') throw new Error('SMTP receipt settings require --smtp-receive on');
let receipt;
if (receiveFlag === 'on' || (savedReceipt && receiveFlag !== 'off')) {
  if (!value('--internet-profile') && !savedReceipt) throw new Error('SMTP receipt requires --internet-profile, --smtp-cert and --smtp-key');
  if (Boolean(value('--smtp-cert')) !== Boolean(value('--smtp-key'))) throw new Error('Provide both --smtp-cert and --smtp-key');
  // Validate everything, including a saved certificate's expiry, while the
  // running installation is still untouched.
  receipt = await planReceipt({ domain: String(value('--domain')).trim().toLowerCase(), ...network,
    profile: value('--internet-profile') ? JSON.parse(await readFile(value('--internet-profile'), 'utf8')) : savedReceipt.profile,
    certFile: value('--smtp-cert') ?? savedReceipt?.certFile, keyFile: value('--smtp-key') ?? savedReceipt?.keyFile });
}
const registration = flags.includes('--registration') ? value('--registration') : undefined;
if (flags.includes('--registration') && !['open', 'closed'].includes(registration)) throw new Error('Choose --registration open or closed');
const sendFlag = flags.includes('--smtp-send') ? value('--smtp-send') : undefined;
if (flags.includes('--smtp-send') && !sendModes.includes(sendFlag)) throw new Error('Choose --smtp-send off, prepare or on');
const sendMode = sendFlag ?? await readSend(state);
// Failure notices come back by SMTP: never send without open receipt.
if (sendMode !== 'off' && !receipt) throw new Error('External sending requires SMTP receipt; use --smtp-receive on, or --smtp-send off');
if (sendFlag === 'on') {
  if (!previous) throw new Error('Install with --smtp-send prepare first, then publish its DNS records');
  await checkBeforeSend({ state, profile: receipt.profile, runtime: receiptRuntime(state, previous) });
}
if (movingToTor) {
  // Sessions, passkeys and device-held OpenPGP keys belong to the old origin.
  const users = await new Promise((accept, reject) => {
    const child = spawn('docker', ['compose', '-f', join(state, 'compose.json'), 'exec', '-T', 'app', 'node', '-e', "const{DatabaseSync}=require('node:sqlite');console.log(new DatabaseSync('/runtime/native/mail.sqlite',{readOnly:true}).prepare('SELECT count(*) n FROM user').get().n)"], { stdio: ['ignore', 'pipe', 'inherit'] });
    let output = ''; child.stdout.on('data', (chunk) => { output += chunk; });
    child.once('error', reject);
    child.once('close', (code) => (code === 0 ? accept(output.trim()) : reject(new Error('Cannot check existing users; start this installation first'))));
  });
  if (users !== '0') throw new Error('This installation already has users. Changing its web address would separate them from their device keys; use a separate installation');
}
if (previous && (networkChanged || movingToTor)) {
  if (!value('--backup-output') || !value('--recovery-key')) throw new Error('Changing the SMTP network or web access requires --backup-output and --recovery-key before configuration changes');
  await backup({ state, output: value('--backup-output'), keyFile: value('--recovery-key') });
}
const installation = await renderLocalInstall({ domain: value('--domain'), output: state, port: Number(value('--port') ?? 18787), runtime: value('--runtime'), https: flags.includes('--https'), origin: value('--origin'), certFile: value('--tls-cert'), keyFile: value('--tls-key'), smtpTunnel: network.smtpTunnel, smtpTransport: network.smtpTransport, renewLocalTls: flags.includes('--renew-local-tls'), replaceOrigin: movingToTor, smtpSend: sendMode === 'on', registration, mailboxQuotaMb: flags.includes('--mailbox-quota-mb') ? Number(value('--mailbox-quota-mb')) : undefined, volumeDir: value('--volume-dir'), webAccess: tor ? { mode: 'tor-only' } : flags.includes('--vpn-cidrs') ? { mode: 'vpn-only', cidrs: (value('--vpn-cidrs') ?? '').split(',').filter(Boolean) } : undefined });
if (receipt) await saveReceipt(state, receipt);
else if (receiveFlag === 'off') await disableReceipt(state);
if (sendFlag) await saveSend(state, sendFlag);
const base = ['compose', '-f', join(state, 'compose.json')];
async function docker(args, extra = [], { guard = false } = {}) {
  await new Promise((accept, reject) => {
    const child = spawn('docker', [...base, ...extra, ...args], { stdio: 'inherit' });
    const watch = guard ? guardMemory(child) : null;
    child.once('error', (error) => { watch?.stop(); reject(error); });
    child.once('exit', (code) => {
      watch?.stop();
      if (code === 0) accept();
      else reject(new Error(`Docker command failed (${code})${watch?.reason() ? `, ${watch.reason()}` : ''}; existing data retained in ${state}`));
    });
  });
}
async function dockerHealth() {
  if (installation.runtime !== 'node') {
    if (!(await fetch(`${installation.origin}/login`, { signal: AbortSignal.timeout(5000) })).ok) throw new Error('Legacy web server not ready');
    return;
  }
  await docker(['exec', '-T', 'app', 'node', '-e', "fetch('http://127.0.0.1:8787/healthz',{signal:AbortSignal.timeout(2000)}).then(async r=>{if(!r.ok||(await r.json()).runtime!=='node-sqlite')process.exitCode=1}).catch(()=>{process.exitCode=1})"]);
}
async function ready(check, label) {
  for (let i = 0; i < 90; i++) {
    try { if (await check()) return; } catch { /* Services may still be booting. */ }
    await delay(2000);
  }
  throw new Error(`${label} not ready; inspect docker compose logs locally (they may contain setup credentials)`);
}
const adminUrl = `http://127.0.0.1:${installation.adminPort}`;
const credentialFile = join(state, 'stalwart-admin.json');
let initialized = false;
try { await access(credentialFile); initialized = true; } catch { /* first install */ }
console.log(`Preparing isolated PgMailCryP + Stalwart for ${installation.domain}; no DNS changes.`);
// One image at a time, under the memory guard: parallel builds next to the
// running services can exhaust a host without swap.
// --app-image / --tunnel-image / --tor-image: images already built from this
// source (by the preflight, or on another machine when this one lacks memory).
const given = { app: value('--app-image'), tunnel: value('--tunnel-image'), tor: value('--tor-image') };
const tags = { app: 'local', tunnel: 'smtp-tunnel', tor: 'tor' };
for (const [service, id] of Object.entries(given)) {
  if (!id) continue;
  if (!/^sha256:[0-9a-f]{64}$/.test(id)) throw new Error(`--${service}-image takes an image ID (sha256:...)`);
  await new Promise((accept, reject) => spawn('docker', ['tag', id, `${installation.project}:${tags[service]}`], { stdio: 'inherit' }).once('exit', (code) => code === 0 ? accept() : reject(new Error(`Image ${id} not found; rerun without --${service}-image`))));
  console.log(`Image ${service} reprise (${id.slice(7, 19)}), sans nouvelle construction.`);
}
const appImage = given.app;
if (!flags.includes('--skip-build')) {
  for (const service of [...(appImage ? [] : ['app']), ...(installation.smtpTunnel && !given.tunnel ? ['tunnel'] : []), ...(tor && !given.tor ? ['tor'] : [])]) {
    await requireMemory();
    await docker(['build', service], [], { guard: true });
  }
}
// Every namespace-sharing container must be recreated with the anchor; do not
// leave a dependent process attached to the old network namespace.
// --remove-orphans also stops a tunnel sidecar absent from the new transport;
// volumes and the WireGuard key are retained.
if (previous && (networkChanged || movingToTor)) await docker(['down', '--remove-orphans']);
// With sending on, no message may enter Stalwart before DKIM and the
// verified-TLS route are back. The application and Stalwart keep their queues.
if (sendMode === 'on') { await docker(['stop', 'bridge']); await docker(['up', '-d', 'app']); }
else await docker(['up', '-d', 'app', 'bridge']);
if (previous?.tls && previous.tls.fingerprint !== installation.tls?.fingerprint) await docker(['restart', 'app']);
if (!initialized) {
  // Keep the recovery value only through first bootstrap. Never put it in argv.
  const recoveryPath = join(state, 'bootstrap-recovery.env');
  let password;
  try { password = (await readFile(recoveryPath, 'utf8')).trim().split('admin:')[1]; }
  // Hex: Stalwart 1.2.3 rejects a recovery password starting with "_",
  // which base64url drew about once in 64 installs.
  catch { password = randomBytes(32).toString('hex'); await writeFile(recoveryPath, `STALWART_RECOVERY_ADMIN=admin:${password}\n`, { mode: 0o600 }); }
  if (!password) throw new Error('Invalid private bootstrap recovery file');
  const override = join(state, 'bootstrap-compose.json');
  await writeFile(override, JSON.stringify({ services: { stalwart: { env_file: [recoveryPath] } } }), { mode: 0o600 });
  await docker(['up', '-d', 'stalwart'], ['-f', override]);
  await ready(async () => { await stalwartClient(adminUrl, 'admin', password)('Bootstrap', 'get', { ids: ['singleton'] }); return true; }, 'Stalwart bootstrap');
  await bootstrapStalwart({ url: adminUrl, username: 'admin', password, domain: installation.domain, credentialFile });
}
await docker(['up', '-d', 'stalwart']);
const credentials = JSON.parse(await readFile(credentialFile, 'utf8'));
await ready(async () => { await stalwartClient(adminUrl, credentials.username, credentials.password)('Domain', 'get'); return true; }, 'Stalwart management');
await configureStalwart({ url: adminUrl, domain: installation.domain, credentialFile, smtpPasswordFile: join(state, 'smtp-password'), ingressPasswordFile: join(state, 'ingress-password') });
await docker(['up', '-d', '--force-recreate', 'stalwart']);
await unlink(join(state, 'bootstrap-recovery.env')).catch(() => {});
await unlink(join(state, 'bootstrap-compose.json')).catch(() => {});
// Health stays on the private loopback channel, including with a local test
// certificate. Never disable certificate verification for installer requests.
await ready(async () => { await dockerHealth(); return true; }, 'PgMailCryP');
// The base configuration above always closes the public listener first.
const opened = receipt ? await applyReceipt({ state, plan: receipt, runtime: receiptRuntime(state, installation) }) : undefined;
let sending;
try { sending = await applySend({ state, mode: sendMode, profile: receipt?.profile, runtime: receiptRuntime(state, installation) }); }
catch (error) { throw new Error(sendMode === 'on' ? `${error.message}. The bridge stays stopped and mail stays queued: fix this and rerun, or use --smtp-send off` : error.message); }
if (sendMode === 'on') await docker(['up', '-d', 'bridge']);
if (tor) {
  await docker(['up', '-d', 'tor']);
  console.log('Vérification de l\'adresse .onion par le réseau Tor (jusqu\'à 10 minutes)…');
  try { await verifyOnion({ state, image: `${installation.project}:tor` }); }
  catch (error) {
    // Being unreachable may be temporary. Missing protection never is.
    if (error.unprotected) await docker(['stop', 'tor']);
    throw new Error(`${error.message}${error.unprotected ? '; Tor was stopped' : '; Tor keeps trying, rerun the installer to check again'}`);
  }
}
// Public-key directory: started only once its certificate is in place.
if (installation.wkd) await docker(['up', '-d', 'wkd']);
// A dependency started by another service's `up` can keep its previous image
// (seen with tor and the SMTP tunnel): recreate anything left behind.
for (const { service, running, tagged } of await imageDrift(state)) {
  console.log(`Recréation de ${service} : conteneur sur l'image ${running}, étiquette ${tagged}.`);
  await docker(['up', '-d', '--no-build', '--no-deps', '--force-recreate', service]);
}
if ((await imageDrift(state)).length) throw new Error('Some containers still run an older image after recreation');
if (flags.includes('--test-accounts')) await docker(['exec', '-T', 'app', 'node', 'infra/local/seed-test.mjs']);
console.log(`Local services ready at ${installation.origin}. Private setup token: ${state}/secrets.json (SETUP_TOKEN).`);
const setupToken = JSON.parse(await readFile(join(state, 'secrets.json'), 'utf8')).SETUP_TOKEN;
await writeFile(join(state, 'setup-url.txt'), `${installation.origin}/setup?token=${encodeURIComponent(setupToken)}\n`, { mode: 0o600 });
await chmod(join(state, 'setup-url.txt'), 0o600);
console.log(`Open the private link in ${state}/setup-url.txt to configure the administrator and first mailbox. Existing installations retain their accounts.`);
if (tor) {
  console.log(`\nWebmail par Tor : ${installation.origin}
Adresse vérifiée par Tor, et refusée sans la clé d'accès. Ouvre-la avec Tor Browser : il demandera la clé gardée dans ${join(state, 'tor', 'client', 'access-key.txt')}.
Garde cette clé secrète. Aucun DNS ni port web n'est nécessaire.`);
}
if (edge) {
  const folder = await writeVpsBundle(state, installation.wkd ? { ...edge, wkd: true } : edge, { sshPort });
  console.log(`\nTransport VPS : fichiers prêts dans ${folder} (clés publiques uniquement).
Copie ce dossier sur le VPS dédié, puis exécute-y : sudo sh install.sh
Le pare-feu du VPS gardera SSH ouvert sur le port ${sshPort}. Si ton port SSH est différent, relance avec --vps-ssh-port.
Configure le PTR de ${edge.publicIPv4} chez l'hébergeur. Aucun port n'est à ouvrir sur la box.${installation.wkd ? `\nAnnuaire de clés : publie ${installation.wkd.host} A ${edge.publicIPv4} (DNS seulement) ; le VPS transmet aussi le port 443, et uniquement vers l'annuaire.` : ''}`);
} else if (network.smtpTransport.mode === 'direct') {
  console.log(`\nTransport direct : redirige TCP 25 de la box (et de chaque routeur) vers ${network.smtpTransport.bindIPv4}. Réserve cette adresse dans le DHCP.
L'ouverture ENTRANTE n'est pas encore prouvée. Teste-la depuis un autre réseau : voir docs/internet-smtp.md.
Demande aussi à ton fournisseur Internet un PTR vers ton nom SMTP.`);
}
if (opened) {
  console.log(`\nRéception SMTP ouverte sur ce serveur et contrôlée localement (TLS obligatoire, certificat, refus du relais). Certificat valide jusqu'au ${opened.expires}.
${sending.status === 'off' ? 'Envoi externe désactivé. Pour le préparer : --smtp-send prepare.' : ''}`);
  if (sending.status === 'prepared') console.log(`\nEnvoi externe PRÉPARÉ, rien ne part encore. Publie les enregistrements DNS de ${dnsFile(state)}, puis relance avec --smtp-send on.`);
  if (sending.status === 'on') console.log('\nEnvoi externe OUVERT : messages OpenPGP uniquement, signés par DKIM, TLS vérifié obligatoire. Teste un vrai message dans les deux sens.');
} else if (network.smtpTransport.mode !== 'local') {
  console.log('Transport SMTP préparé, réception FERMÉE. Pour l\'ouvrir : --smtp-receive on --internet-profile PROFIL --smtp-cert CERT --smtp-key CLE (docs/internet-smtp.md). Le MX et le SPF restent retenus.');
}
console.log(installation.registration === 'open'
  ? `\nInscriptions OUVERTES : toute personne qui atteint le webmail et reçoit un code d’invitation (Administration → Installation) peut créer un compte sur ${installation.origin}/inscription.${tor ? ' Avec Tor, donne à chaque personne sa propre clé : node infra/server/tor-access.mjs add NOM --state ' + state + '.' : ''} Pour fermer : --registration closed.`
  : '\nInscriptions fermées. Pour permettre à d\'autres personnes de créer un compte : --registration open.');
