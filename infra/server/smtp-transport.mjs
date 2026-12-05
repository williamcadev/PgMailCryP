// SPDX-License-Identifier: Apache-2.0
import { isIP } from 'node:net';
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes } from 'node:crypto';
import { lstat, mkdir, readFile, writeFile, rename } from 'node:fs/promises';
import { join } from 'node:path';
import { validateSmtpTunnel } from './smtp-tunnel.mjs';

export const smtpModes = ['local', 'direct', 'vps'];

export function validateSmtpTransport(input) {
  if (!input || !smtpModes.includes(input.mode)) throw new Error('Choose local, direct or vps SMTP transport');
  if (input.mode !== 'direct') return { mode: input.mode };
  // Bind one explicit server address. Never publish SMTP on every interface.
  const first = Number(String(input.bindIPv4).split('.')[0]);
  if (isIP(input.bindIPv4) !== 4 || first === 0 || first === 127 || first >= 224) throw new Error('Direct SMTP requires the IPv4 address of this server (--smtp-bind)');
  return { mode: 'direct', bindIPv4: input.bindIPv4 };
}

/** One transport at a time. Omitting the choice keeps the installed transport;
 * choosing direct or local explicitly drops a previously installed tunnel. */
export function resolveSmtpTransport({ requested, smtpTunnel, previous }) {
  const installed = previous?.smtpTransport ?? { mode: previous?.smtpTunnel ? 'vps' : 'local' };
  let transport = requested ?? (smtpTunnel ? { mode: 'vps' } : installed);
  if (transport.mode === 'direct' && transport.bindIPv4 === undefined && installed.mode === 'direct') transport = installed;
  transport = validateSmtpTransport(transport);
  if (transport.mode !== 'vps') {
    if (smtpTunnel) throw new Error(`A tunnel profile cannot be combined with ${transport.mode} SMTP transport`);
    return { smtpTransport: transport, smtpTunnel: undefined };
  }
  const tunnel = smtpTunnel ?? (installed.mode === 'vps' ? previous?.smtpTunnel : undefined);
  if (!tunnel) throw new Error('VPS transport requires --smtp-tunnel-profile, or --vps-ip, --vps-interface and --vps-public-key');
  return { smtpTransport: transport, smtpTunnel: validateSmtpTunnel(tunnel) };
}

// PKCS#8 header of a raw X25519 key, so `wg` is not required on this host.
const x25519Header = Buffer.from('302e020100300506032b656e04220420', 'hex');
export function wireguardPublicKey(privateKey) {
  const raw = Buffer.from(privateKey, 'base64');
  if (raw.length !== 32 || raw.toString('base64') !== privateKey) throw new Error('Invalid WireGuard private key');
  const key = createPublicKey(createPrivateKey({ key: Buffer.concat([x25519Header, raw]), format: 'der', type: 'pkcs8' }));
  return Buffer.from(key.export({ format: 'jwk' }).x, 'base64url').toString('base64');
}

/** Create or reuse the origin identity. The private key never leaves STATE. */
export async function ensureOriginKey(state) {
  const folder = join(state, 'network'), path = join(folder, 'smtp.key');
  await mkdir(folder, { recursive: true, mode: 0o700 });
  let info;
  try { info = await lstat(path); } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    const raw = Buffer.from(generateKeyPairSync('x25519').privateKey.export({ format: 'jwk' }).d, 'base64url').toString('base64');
    await writeFile(path, `${raw}\n`, { flag: 'wx', mode: 0o600 });
    info = await lstat(path);
  }
  if (!info.isFile() || info.mode & 0o077) throw new Error('The SMTP WireGuard key must be a private regular file (chmod 600)');
  return wireguardPublicKey((await readFile(path, 'utf8')).trim());
}

export function vpsProfiles({ publicIPv4, publicInterface, vpsPublicKey, originPublicKey, port = 51820, edgeAddress = '10.253.25.1', originAddress = '10.253.25.2' }) {
  if (vpsPublicKey === originPublicKey) throw new Error('The VPS and this server need different WireGuard keys');
  const shared = { version: 1, publicIPv4, port, edgeAddress, originAddress };
  return {
    origin: validateSmtpTunnel({ ...shared, role: 'origin', peerPublicKey: vpsPublicKey }),
    edge: validateSmtpTunnel({ ...shared, role: 'edge', publicInterface, peerPublicKey: originPublicKey }),
  };
}

/** Files for a DEDICATED VPS. They contain public keys only. */
export async function vpsBundle(edge, { sshPort = 22 } = {}) {
  edge = validateSmtpTunnel(edge);
  if (edge.role !== 'edge') throw new Error('The VPS bundle requires an edge profile');
  if (!Number.isInteger(sshPort) || sshPort < 1 || sshPort > 65535 || sshPort === 25) throw new Error('Invalid VPS SSH port');
  const source = (path) => readFile(new URL(`../../${path}`, import.meta.url), 'utf8');
  const up = '/usr/bin/node /opt/pgmailcryp-network/infra/server/smtp-tunnel.mjs up --profile /etc/pgmailcryp/smtp-tunnel.json --key-file /etc/pgmailcryp/smtp.key';
  return {
    'smtp-tunnel.json': JSON.stringify(edge, null, 2) + '\n',
    // Port 25 is forwarded, not accepted as local input. "add" then "delete"
    // makes reloads idempotent without flushing any other firewall table.
    // Numeric ICMP/ICMPv6: minimal systems have no /etc/protocols names.
    'edge-firewall.nft': `add table inet pgmailcryp_edge_host
delete table inet pgmailcryp_edge_host
table inet pgmailcryp_edge_host {
  chain input { type filter hook input priority filter - 10; policy drop;
    ct state invalid drop
    ct state established,related accept
    iifname "lo" accept
    meta l4proto { 1, 58 } accept
    udp sport 67 udp dport 68 accept
    udp sport 547 udp dport 546 accept
    tcp dport ${sshPort} accept
    udp dport ${edge.port} accept
  }
}
`,
    '90-pgmailcryp-smtp.conf': 'net.ipv4.ip_forward = 1\nnet.ipv4.conf.all.rp_filter = 0\nnet.ipv4.conf.default.rp_filter = 0\n',
    'pgmailcryp-edge-firewall.service': `[Unit]
Description=PgMailCryP dedicated edge host firewall
Wants=network-pre.target
Before=network-pre.target
After=systemd-sysctl.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/pgmailcryp/edge-firewall.nft
ExecReload=/usr/sbin/nft -f /etc/pgmailcryp/edge-firewall.nft

[Install]
WantedBy=multi-user.target
`,
    'pgmailcryp-smtp-edge.service': `[Unit]
Description=PgMailCryP SMTP packet tunnel (no mail storage or TLS termination)
Wants=network-online.target
Requires=pgmailcryp-edge-firewall.service
After=network-online.target pgmailcryp-edge-firewall.service systemd-sysctl.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${up}
ExecReload=${up}
Restart=on-failure
RestartSec=10
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
`,
    'smtp-tunnel.mjs': await source('infra/server/smtp-tunnel.mjs'),
    'web-access.mjs': await source('apps/server/src/web-access.mjs'),
    'install.sh': `#!/bin/sh
# Run as root on a DEDICATED VPS only. The firewall keeps SSH port ${sshPort} open
# and drops other unsolicited host traffic except WireGuard UDP ${edge.port}.
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "Run as root (sudo sh install.sh)" >&2; exit 1; }
for tool in node wg nft ip systemctl; do command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }; done
[ -f /etc/pgmailcryp/smtp.key ] || { echo "Create the VPS WireGuard key first" >&2; exit 1; }
ip -4 -o addr show dev ${edge.publicInterface} | grep -qF " ${edge.publicIPv4}/" || { echo "${edge.publicIPv4} is not assigned to ${edge.publicInterface}" >&2; exit 1; }
nft -c -f edge-firewall.nft
install -D -m 600 smtp-tunnel.json /etc/pgmailcryp/smtp-tunnel.json
install -D -m 600 edge-firewall.nft /etc/pgmailcryp/edge-firewall.nft
install -D -m 644 90-pgmailcryp-smtp.conf /etc/sysctl.d/90-pgmailcryp-smtp.conf
install -D -m 644 smtp-tunnel.mjs /opt/pgmailcryp-network/infra/server/smtp-tunnel.mjs
install -D -m 644 web-access.mjs /opt/pgmailcryp-network/apps/server/src/web-access.mjs
install -m 644 pgmailcryp-edge-firewall.service pgmailcryp-smtp-edge.service /etc/systemd/system/
sysctl -q -p /etc/sysctl.d/90-pgmailcryp-smtp.conf
systemctl daemon-reload
systemctl enable pgmailcryp-edge-firewall.service pgmailcryp-smtp-edge.service
systemctl restart pgmailcryp-edge-firewall.service pgmailcryp-smtp-edge.service
echo "VPS tunnel configured. Open a second SSH session before closing this one."
`,
    // Upgrades: install the new files, prove the tunnel came back, or put the
    // previous files back. Argument: the SSH port the update arrives on.
    'update.sh': `#!/bin/sh
set -u
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "Run as root" >&2; exit 1; }
ssh_port="\${1:-}"
# Never lock out the session doing the update.
[ -n "$ssh_port" ] && grep -q "tcp dport $ssh_port accept" edge-firewall.nft || { echo "REFUSED: the new firewall would close SSH port \${ssh_port:-?}" >&2; exit 3; }
nft -c -f edge-firewall.nft || { echo "REFUSED: invalid firewall" >&2; exit 3; }
set -- smtp-tunnel.json:/etc/pgmailcryp/smtp-tunnel.json edge-firewall.nft:/etc/pgmailcryp/edge-firewall.nft 90-pgmailcryp-smtp.conf:/etc/sysctl.d/90-pgmailcryp-smtp.conf smtp-tunnel.mjs:/opt/pgmailcryp-network/infra/server/smtp-tunnel.mjs web-access.mjs:/opt/pgmailcryp-network/apps/server/src/web-access.mjs pgmailcryp-edge-firewall.service:/etc/systemd/system/pgmailcryp-edge-firewall.service pgmailcryp-smtp-edge.service:/etc/systemd/system/pgmailcryp-smtp-edge.service
changed=0
for pair in "$@"; do cmp -s "\${pair%%:*}" "\${pair#*:}" || changed=1; done
[ "$changed" = 1 ] || { echo "UNCHANGED"; exit 0; }
backup="/var/backups/pgmailcryp-edge-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$backup"; chmod 700 "$backup"
for pair in "$@"; do dest="\${pair#*:}"; [ -e "$dest" ] && install -D -m 600 "$dest" "$backup$dest"; done
healthy() {
  systemctl is-active -q pgmailcryp-edge-firewall.service pgmailcryp-smtp-edge.service || return 1
  # WireGuard renews handshakes every 2 minutes: alive means a handshake under
  # 3 minutes old AND bytes still arriving from the origin after the restart.
  start=$(date +%s); rx0=$(wg show pgsmtp0 transfer 2>/dev/null | awk '{s+=$2} END {print s+0}')
  while [ $(( $(date +%s) - start )) -lt 150 ]; do
    sleep 5
    now=$(date +%s)
    last=$(wg show pgsmtp0 latest-handshakes 2>/dev/null | awk '{print $2}' | sort -n | tail -1)
    rx=$(wg show pgsmtp0 transfer 2>/dev/null | awk '{s+=$2} END {print s+0}')
    [ -n "$last" ] && [ "$last" -gt 0 ] && [ $(( now - last )) -lt 180 ] && [ "$rx" -gt "$rx0" ] && return 0
  done
  return 1
}
if sh install.sh >/dev/null && healthy; then echo "UPDATED $backup"; exit 0; fi
echo "Update failed; restoring $backup" >&2
for pair in "$@"; do dest="\${pair#*:}"; [ -e "$backup$dest" ] && install -D -m "$(case "$dest" in /etc/pgmailcryp/*) echo 600;; *) echo 644;; esac)" "$backup$dest" "$dest"; done
sysctl -q -p /etc/sysctl.d/90-pgmailcryp-smtp.conf || true
systemctl daemon-reload
systemctl restart pgmailcryp-edge-firewall.service pgmailcryp-smtp-edge.service
healthy && echo "ROLLED-BACK $backup" || echo "ROLLBACK-UNHEALTHY $backup"
exit 1
`,
  };
}

export async function writeVpsBundle(state, edge, options) {
  const folder = join(state, 'network', 'vps');
  await mkdir(folder, { recursive: true, mode: 0o700 });
  for (const [name, content] of Object.entries(await vpsBundle(edge, options))) {
    const temporary = join(folder, `.${name}-${randomBytes(8).toString('hex')}`);
    await writeFile(temporary, content, { flag: 'wx', mode: 0o600 });
    await rename(temporary, join(folder, name));
  }
  return folder;
}

export const vpsKeyCommand = `sudo sh -c 'umask 077; mkdir -p /etc/pgmailcryp; test -e /etc/pgmailcryp/smtp.key || wg genkey > /etc/pgmailcryp/smtp.key; wg pubkey < /etc/pgmailcryp/smtp.key'`;

/** Interactive first-run choice. There is no silent default: the administrator
 * decides, with the measured result in view. */
export async function askSmtpTransport({ ask, say, probe, defaultBind }) {
  say('\nTransport SMTP Internet. Test du port 25 sortant (aucun courriel envoyé)…');
  const { status } = await probe();
  say({
    open: 'Port 25 sortant : OUVERT. Le mode direct est possible si ta box peut aussi rediriger le port 25 entrant.',
    filtered: 'Port 25 sortant : BLOQUÉ (box, routeur ou fournisseur Internet). Le mode VPS est recommandé.',
    unknown: 'Port 25 sortant : INDÉTERMINÉ. Vérifie la connexion Internet avant de choisir le mode direct.',
  }[status]);
  say(`
  1) Direct : ouvrir et rediriger le port TCP 25 de la box vers ce serveur
  2) VPS    : tunnel WireGuard vers un VPS externe, aucun port à ouvrir sur la box
  3) Local  : installation de test, sans SMTP Internet`);
  let mode;
  while (!mode) {
    mode = { 1: 'direct', 2: 'vps', 3: 'local' }[(await ask('Choix [1/2/3] : ')).trim()];
    if (mode === 'direct' && status !== 'open') { say('Le mode direct exige un port 25 sortant ouvert. Choisis VPS ou Local.'); mode = undefined; }
  }
  if (mode === 'local') return { mode };
  if (mode === 'direct') return { mode, bindIPv4: (await ask(`Adresse IPv4 de ce serveur${defaultBind ? ` [${defaultBind}]` : ''} : `)).trim() || defaultBind };
  say(`
Sur un VPS dédié (Debian 13 conseillé) où le port 25 est autorisé dans les deux sens :
  sudo apt-get install -y nodejs wireguard-tools nftables iproute2
  ${vpsKeyCommand}
La dernière commande affiche la clé PUBLIQUE du VPS. Ne copie jamais la clé privée.
« ip -4 route show default » y indique l'interface réseau (après « dev »).`);
  return {
    mode,
    vps: {
      publicIPv4: (await ask('IPv4 publique du VPS : ')).trim(),
      publicInterface: (await ask('Interface réseau du VPS (ex. ens3) : ')).trim(),
      vpsPublicKey: (await ask('Clé publique WireGuard du VPS : ')).trim(),
    },
  };
}
