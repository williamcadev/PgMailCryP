// SPDX-License-Identifier: Apache-2.0
// Guided installation: asks the questions, shows the exact installer command,
// runs it only after "oui", then lists the steps that remain (VPS, DNS,
// backups, Tor keys). It decides nothing silently: every choice is the
// administrator's, with measured facts (memory, disk, outgoing port 25) shown.
//
//   node infra/local/wizard.mjs
import { createInterface } from 'node:readline/promises';
import { spawn, execFileSync } from 'node:child_process';
import { statfs } from 'node:fs/promises';
import { networkInterfaces, homedir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { realpathSync } from 'node:fs';
import { askSmtpTransport } from '../server/smtp-transport.mjs';
import { probeOutbound } from '../server/smtp-probe.mjs';
import { availableMemory, BUILD_MIN_MB, SWAP_ADVICE } from '../server/memory-guard.mjs';

const DOMAIN = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const CIDR = /^(?:\d{1,3}\.){3}\d{1,3}\/\d{1,2}$|^[0-9a-f:]+\/\d{1,3}$/i;

/** The installer arguments for a set of answers. Pure, so it can be tested. */
export function buildInstallArgs(a) {
  if (!DOMAIN.test(a.domain ?? '')) throw new Error('Nom de domaine invalide');
  const args = ['--domain', a.domain, '--state', a.state];
  if (a.web === 'tor') args.push('--web-access', 'tor');
  else if (a.web === 'vpn') {
    if (!a.cidrs?.length || !a.cidrs.every((c) => CIDR.test(c))) throw new Error('Réseaux VPN invalides');
    args.push('--vpn-cidrs', a.cidrs.join(','), '--https');
  } else throw new Error('Choisis Tor ou VPN pour le webmail');
  args.push('--smtp-mode', a.smtp.mode);
  if (a.smtp.mode === 'direct' && a.smtp.bindIPv4) args.push('--smtp-bind', a.smtp.bindIPv4);
  if (a.smtp.mode === 'vps') {
    const v = a.smtp.vps ?? {};
    args.push('--vps-ip', v.publicIPv4, '--vps-interface', v.publicInterface, '--vps-public-key', v.vpsPublicKey);
    if (a.sshPort && a.sshPort !== 22) args.push('--vps-ssh-port', String(a.sshPort));
  }
  args.push('--registration', a.registration === 'open' ? 'open' : 'closed');
  if (!Number.isInteger(a.quotaMb) || a.quotaMb < 0) throw new Error('Quota invalide');
  args.push('--mailbox-quota-mb', String(a.quotaMb));
  if (a.volumeDir) args.push('--volume-dir', a.volumeDir);
  return args;
}

/** What remains after the installer, in order. */
export function nextSteps(a, source) {
  const s = (cmd) => `    ${cmd}`;
  const steps = [];
  if (a.smtp.mode === 'vps') steps.push('VPS : copie le dossier STATE/network/vps sur le VPS puis exécute « sudo sh install.sh ». Pour les mises à jour suivantes :', s(`node ${source}/infra/server/vps-update.mjs --state ${a.state} --ssh UTILISATEUR@VPS`));
  if (a.smtp.mode !== 'local') {
    steps.push('Réception et envoi Internet : prépare le profil et le certificat SMTP (docs/internet-smtp.md), puis relance l’installateur avec --smtp-receive on et --smtp-send prepare.');
    steps.push('DNS (Cloudflare, jeton limité à Zone → DNS → Edit, chmod 600) : voir la différence, puis appliquer avec le hash affiché :', s(`node ${source}/infra/server/dns.mjs plan --state ${a.state} --token-file JETON`));
  }
  steps.push('Sauvegardes chiffrées et tâches quotidiennes :', s(`node ${source}/infra/server/maintenance.mjs keygen --output CLE_DE_RECUPERATION`), s(`sudo ${source}/infra/server/routine.sh install ${source}`), s(`${source}/infra/server/routine.sh offsite-setup UTILISATEUR@MACHINE:DOSSIER`));
  if (a.web === 'tor') steps.push('Une clé Tor par personne :', s(`node ${source}/infra/server/tor-access.mjs add NOM --state ${a.state}`));
  steps.push('Vérification complète :', s(`node ${source}/infra/server/doctor.mjs --state ${a.state}`));
  return steps;
}

async function facts(state) {
  const lines = [];
  let ok = true;
  const node = Number(process.versions.node.split('.')[0]);
  if (node < 24) { ok = false; lines.push(`✗ Node ${process.versions.node} : Node 24 ou plus est requis.`); } else lines.push(`✓ Node ${process.versions.node}`);
  try { execFileSync('docker', ['compose', 'version'], { stdio: 'ignore' }); lines.push('✓ Docker Compose'); } catch { ok = false; lines.push('✗ Docker Compose introuvable.'); }
  const memory = await availableMemory();
  if (memory !== null && memory < BUILD_MIN_MB) lines.push(`! Mémoire disponible ${memory} MiB, ${BUILD_MIN_MB} MiB nécessaires pour construire. Arrête d’autres services, ou ajoute de la mémoire compressée (rien sur disque) :\n    ${SWAP_ADVICE}`);
  else lines.push(`✓ Mémoire disponible ${memory ?? '?'} MiB`);
  const disk = await statfs(dirname(resolve(state))).catch(() => null);
  if (disk) { const gb = (disk.bavail * disk.bsize) / 1e9; lines.push(`${gb < 10 ? '!' : '✓'} Disque libre ${gb.toFixed(1)} Go${gb < 10 ? ' : moins de 10 Go, prévois plus pour le courrier et les sauvegardes.' : ''}`); }
  return { ok, lines };
}

async function main() {
  const source = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const ask = async (question, fallback = '') => ((await rl.question(question)).trim() || fallback);
  const choose = async (question, options) => { for (;;) { const value = await ask(question); if (options[value]) return options[value]; console.log('Réponse non reconnue.'); } };
  try {
    console.log('PgMailCryP : installation guidée. Rien n’est modifié avant ta confirmation finale.\n');
    const vault = '/srv/pgmailcryp';
    const defaultState = await statfs(vault).then(() => join(vault, 'state'), () => join(homedir(), 'pgmailcryp-state'));
    const state = resolve(await ask(`Dossier d’état (secrets, base, courrier) [${defaultState}] : `, defaultState));
    if (!state.startsWith(vault)) console.log('Conseil : garde ce dossier dans un volume chiffré (infra/server/vault.sh), le serveur y garde clés et courrier.');
    const check = await facts(state);
    console.log(`\n${check.lines.join('\n')}\n`);
    if (!check.ok) throw new Error('Corrige les points marqués ✗ puis relance.');
    let domain;
    while (!DOMAIN.test(domain ?? '')) domain = (await ask('Domaine du courriel (ex. exemple.org) : ')).toLowerCase();
    console.log('\nAccès au webmail :\n  1) Tor, adresse .onion avec une clé par personne (recommandé, aucun port web ouvert)\n  2) VPN seulement (HTTPS limité aux réseaux du VPN)');
    const web = await choose('Choix [1/2] : ', { 1: 'tor', 2: 'vpn' });
    const cidrs = web === 'vpn' ? (await ask('Réseaux du VPN, séparés par des virgules (ex. 10.8.0.0/24) : ')).split(',').map((c) => c.trim()).filter(Boolean) : [];
    const defaultBind = Object.entries(networkInterfaces()).filter(([name]) => /^(en|eth|wl)/.test(name)).flatMap(([, list]) => list).find((item) => item.family === 'IPv4' && !item.internal)?.address;
    const smtp = await askSmtpTransport({ ask: (q) => rl.question(q), say: console.log, probe: probeOutbound, defaultBind });
    const sshPort = smtp.mode === 'vps' ? Number(await ask('Port SSH du VPS, gardé ouvert par son pare-feu [22] : ', '22')) : 22;
    console.log('\nInscriptions :\n  1) Fermées : seul l’administrateur crée les comptes\n  2) Ouvertes avec un code d’invitation à usage unique');
    const registration = await choose('Choix [1/2] : ', { 1: 'closed', 2: 'open' });
    const quotaMb = Number(await ask('Quota de courrier reçu par boîte, en Mio (0 = illimité) [2048] : ', '2048'));
    const answers = { domain, state, web, cidrs, smtp, sshPort, registration, quotaMb };
    const args = buildInstallArgs(answers);
    const shown = args.map((part, i) => args[i - 1] === '--vps-public-key' ? `${part.slice(0, 6)}…` : part).join(' ');
    console.log(`\nCommande prête :\n  node ${source}/infra/local/install.mjs ${shown}\n`);
    if ((await ask('Lancer l’installation maintenant ? [oui/non] : ')).toLowerCase() !== 'oui') { console.log('Rien n’a été modifié.'); return; }
    rl.close();
    const code = await new Promise((done) => spawn(process.execPath, [join(source, 'infra/local/install.mjs'), ...args], { stdio: 'inherit' }).once('exit', done));
    if (code !== 0) throw new Error(`L’installateur s’est arrêté (code ${code}). Les données déjà présentes sont conservées ; corrige puis relance l’assistant.`);
    console.log(`\nInstallation terminée. Étapes restantes :\n${nextSteps(answers, source).map((line) => (line.startsWith('    ') ? line : `• ${line}`)).join('\n')}`);
  } finally { rl.close(); }
}

const isMain = (() => { try { return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href; } catch { return false; } })();
if (isMain) main().catch((error) => { console.error(error.message); process.exitCode = 1; });
