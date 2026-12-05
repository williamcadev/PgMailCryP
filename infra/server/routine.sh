#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Daily upkeep of a PgMailCryP installation kept in the encrypted vault:
# certificate renewal, an encrypted backup, rotation, an optional copy of
# that (already encrypted) backup to another machine, a weekly restore test
# and a weekly check for Stalwart, Node and Tor updates. A separate monitor
# runs every 15 minutes, outside the vault, and sends alerts.
#
#   sudo infra/server/routine.sh install [SOURCE]   # daily timer and monitor, as the calling user;
#                                          SOURCE: a stable link to the current source folder,
#                                          outside the vault
#   sudo infra/server/routine.sh remove
#   infra/server/routine.sh run              # what the timer runs; safe to run by hand
#   infra/server/routine.sh status
#   infra/server/routine.sh offsite-setup USER@HOST:DIRECTORY        # guided off-site copy
#   sudo infra/server/routine.sh alert-setup HTTPS_URL [HEARTBEAT_URL] # where alerts go
#
# Alerts: the vault stays closed (restart), a certificate is not renewed, the
# disk fills up, backups, the off-site copy or the restore test stop, a
# service or a timer fails, an update is available. HTTPS_URL receives ntfy
# style POSTs (e.g. https://ntfy.sh/A-LONG-RANDOM-TOPIC); HEARTBEAT_URL (e.g. a
# healthchecks.io ping) is called every run so that silence itself alerts.
#
# Nothing runs while the vault is closed (except the monitor). Optional files in MOUNT/keys:
#   cloudflare-acme.token  token limited to Zone → DNS → Edit on the mail zone:
#                          enables unattended DNS-01 renewal
#   offsite-target         written by offsite-setup, e.g. backup@203.0.113.5:pgmailcryp-backups
#   offsite_ed25519        SSH key allowed only to write there
set -euo pipefail
umask 077

MOUNT=${PGMAILCRYP_VAULT_MOUNT:-/srv/pgmailcryp}
KEEP=${PGMAILCRYP_BACKUP_KEEP:-7}
# Physical path: Node runs a script's main block only under its real path.
SOURCE=$(cd "$(dirname "$(readlink -f "$0")")/../.." && pwd -P)
STATE=$MOUNT/state KEYS=$MOUNT/keys BACKUPS=$MOUNT/backups ACME=$MOUNT/keys/acme
UNIT=pgmailcryp-routine MONITOR=pgmailcryp-monitor

log() { echo "routine: $*"; }
fail() { echo "routine: $*" >&2; exit 1; }

renew_certificate() {
  [ -d "$ACME/config/renewal" ] || { log "no certificate managed here"; return 0; }
  local token=$KEYS/cloudflare-acme.token
  if [ ! -f "$token" ]; then
    local cert expires days
    cert=$(ls "$ACME"/config/live/*/fullchain.pem 2>/dev/null | head -1) || true
    [ -n "$cert" ] || return 0
    expires=$(date -d "$(openssl x509 -enddate -noout -in "$cert" | cut -d= -f2)" +%s)
    days=$(( (expires - $(date +%s)) / 86400 ))
    if [ "$days" -le 30 ]; then log "WARNING: certificate expires in $days days and no Cloudflare token allows unattended renewal"; else log "certificate valid for $days days (manual renewal)"; fi
    return 0
  fi
  local hook="node $SOURCE/infra/server/acme-dns.mjs"
  certbot renew --non-interactive --config-dir "$ACME/config" --work-dir "$ACME/work" --logs-dir "$ACME/logs" \
    --manual-auth-hook "$hook auth --token $token" --manual-cleanup-hook "$hook cleanup --token $token" \
    --deploy-hook "node $SOURCE/infra/server/smtp-receive.mjs renew-certificate --state $STATE --smtp-cert \$RENEWED_LINEAGE/fullchain.pem --smtp-key \$RENEWED_LINEAGE/privkey.pem && node $SOURCE/infra/server/wkd.mjs renew-certificate --state $STATE --cert \$RENEWED_LINEAGE/fullchain.pem --key \$RENEWED_LINEAGE/privkey.pem" || return 1
}

backup() {
  mkdir -p "$BACKUPS"
  local output
  output=$BACKUPS/auto-$(date +%Y%m%d-%H%M%S).pgm
  node "$SOURCE/infra/server/maintenance.mjs" backup --state "$STATE" --output "$output" --key-file "$KEYS/recovery.key" || return 1
  [ -s "$output" ] || { log "backup produced no archive"; return 1; }
  # Keep the newest KEEP automatic backups; manual ones are never touched.
  ls -1t "$BACKUPS"/auto-*.pgm | tail -n +"$((KEEP + 1))" | while read -r old; do rm -f -- "$old" "$old.images.json"; done
  offsite "$output" || return 1
}

offsite_scp() {
  scp -q -i "$KEYS/offsite_ed25519" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$KEYS/offsite_known_hosts" "$1" "$2/"
}

# Off-site rotation through SFTP (also works on SFTP-only accounts): keep the
# newest PGMAILCRYP_OFFSITE_KEEP automatic backups there, never a manual one.
offsite_sftp() {
  sftp -q -b - -i "$KEYS/offsite_ed25519" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$KEYS/offsite_known_hosts" "$1"
}
offsite_rotate() {
  local target=$1 keep=${PGMAILCRYP_OFFSITE_KEEP:-14} host dir listing old
  host=${target%%:*} dir=${target#*:}
  listing=$(printf 'ls -1t %s/auto-*.pgm\n' "$dir" | offsite_sftp "$host" 2>/dev/null | grep -E '(^|/)auto-[0-9]{8}-[0-9]{6}\.pgm$') || return 0
  old=$(printf '%s\n' "$listing" | tail -n +"$((keep + 1))")
  [ -n "$old" ] || return 0
  printf '%s\n' "$old" | sed -E "s#^(.*/)?#rm $dir/#" | offsite_sftp "$host" >/dev/null || { log "off-site rotation failed"; return 1; }
  log "off-site rotation: $(printf '%s\n' "$old" | grep -c .) old copy(ies) removed, $keep kept"
}

offsite() {
  local target_file=$KEYS/offsite-target key=$KEYS/offsite_ed25519
  [ -f "$target_file" ] || { log "no off-site copy configured"; return 0; }
  [ -f "$key" ] || fail "offsite-target is set but $key is missing"
  local target
  target=$(head -1 "$target_file")
  [[ "$target" =~ ^[a-z_][a-z0-9_-]*@[A-Za-z0-9.:-]+:[A-Za-z0-9._/-]+$ ]] || fail "offsite-target must look like user@host:directory"
  # The archive is already encrypted with the recovery key, which never leaves this vault.
  offsite_scp "$1" "$target" || return 1
  printf '{"at":"%s","file":"%s"}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(basename "$1")" > "$BACKUPS/.last-offsite.json"
  log "off-site copy sent"
  offsite_rotate "$target" || return 1
}

# Open the newest automatic backup and verify it, at most once a week.
restore_test() {
  local record=$BACKUPS/.last-restore-test.json latest
  if [ -f "$record" ] && [ -z "$(find "$record" -mtime +6)" ] && [ "${PGMAILCRYP_FORCE_RESTORE_TEST:-}" != 1 ]; then return 0; fi
  latest=$(ls -1t "$BACKUPS"/auto-*.pgm 2>/dev/null | head -1)
  [ -n "$latest" ] || { log "no backup to test"; return 1; }
  node "$SOURCE/infra/server/maintenance.mjs" verify-backup --input "$latest" --key-file "$KEYS/recovery.key" >/dev/null || return 1
  log "restore test passed: $(basename "$latest")"
}

versions_check() {
  local cache=${PGMAILCRYP_MONITOR_DIR:-$HOME/.local/state/pgmailcryp}/versions-check.json code=0
  if [ -f "$cache" ] && [ -z "$(find "$cache" -mtime +6)" ]; then return 0; fi
  node "$SOURCE/infra/server/versions-check.mjs" --state "$STATE" >/dev/null || code=$?
  [ "$code" -eq 1 ] && log "version check could not reach every release list"
  [ "$code" -eq 2 ] && log "updates available: node $SOURCE/infra/server/versions-check.mjs"
  return 0
}

offsite_setup() {
  local target=${1:-}
  [[ "$target" =~ ^[a-z_][a-z0-9_-]*@[A-Za-z0-9.:-]+:[A-Za-z0-9._/-]+$ ]] || fail "usage: routine.sh offsite-setup USER@HOST:DIRECTORY"
  mountpoint -q "$MOUNT" || fail "open the vault first"
  [ -t 0 ] || fail "offsite-setup needs an interactive terminal (ssh -t)"
  local host=${target#*@}; host=${host%%:*}
  local key=$KEYS/offsite_ed25519 known=$KEYS/offsite_known_hosts answer
  [ -f "$key" ] || ssh-keygen -q -t ed25519 -N '' -C pgmailcryp-offsite -f "$key"
  ssh-keyscan -t ed25519 "$host" 2>/dev/null > "$known.next" && [ -s "$known.next" ] || { rm -f "$known.next"; fail "cannot reach $host over SSH"; }
  echo "Empreinte SSH annoncée par $host :"
  ssh-keygen -lf "$known.next"
  read -r -p "Est-ce bien celle de $host (lue sur la machine elle-même : ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub) ? [oui/non] " answer
  [ "$answer" = oui ] || { rm -f "$known.next"; fail "empreinte non confirmée : rien n'est changé"; }
  mv "$known.next" "$known"
  echo
  echo "Sur $host, ajoute cette ligne à ~/.ssh/authorized_keys du compte ${target%%@*} (un compte dédié est conseillé) :"
  echo "restrict $(cat "$key.pub")"
  echo "Il ne reçoit que des sauvegardes déjà chiffrées ; la clé de récupération reste dans le coffre."
  read -r -p "Appuie sur Entrée quand c'est fait. " _
  local probe=$BACKUPS/.offsite-probe
  date -u > "$probe"
  offsite_scp "$probe" "$target" || { rm -f "$probe"; fail "copy test failed: check the key line and that the directory exists"; }
  rm -f "$probe"
  echo "$target" > "$KEYS/offsite-target"
  log "off-site copy configured; the next daily run sends the newest backup there"
  log "keep the recovery key offline too: without it, the off-site copy cannot be opened"
}

install_units() {
  local owner=$1 source_dir=$2
  umask 022
  cat > "/etc/systemd/system/$UNIT.service" <<UNIT_FILE
[Unit]
Description=PgMailCryP daily certificate renewal, encrypted backup and restore test
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=$owner
ExecStart=$source_dir/infra/server/routine.sh run
UNIT_FILE
  cat > "/etc/systemd/system/$UNIT.timer" <<UNIT_FILE
[Unit]
Description=Daily PgMailCryP upkeep

[Timer]
OnCalendar=*-*-* 04:20
RandomizedDelaySec=20m
Persistent=true

[Install]
WantedBy=timers.target
UNIT_FILE
  # The monitor runs from the source link outside the vault: it must still
  # alert when the vault stays closed after a restart.
  cat > "/etc/systemd/system/$MONITOR.service" <<UNIT_FILE
[Unit]
Description=PgMailCryP health monitor and alerts
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=$owner
ExecStart=/usr/bin/env node $source_dir/infra/server/doctor.mjs alert
UNIT_FILE
  cat > "/etc/systemd/system/$MONITOR.timer" <<UNIT_FILE
[Unit]
Description=PgMailCryP health monitor every 15 minutes

[Timer]
OnBootSec=10min
OnUnitActiveSec=15min
Persistent=true

[Install]
WantedBy=timers.target
UNIT_FILE
  chmod 644 /etc/systemd/system/$UNIT.service /etc/systemd/system/$UNIT.timer /etc/systemd/system/$MONITOR.service /etc/systemd/system/$MONITOR.timer
  systemctl daemon-reload
  systemctl enable --now "$UNIT.timer"
  if [ -f /etc/pgmailcryp/alert.json ]; then systemctl enable --now "$MONITOR.timer"; log "monitor enabled (every 15 minutes)"
  else log "monitor installed but NOT enabled: run sudo $source_dir/infra/server/routine.sh alert-setup URL"; fi
  log "timer installed; runs $source_dir/infra/server/routine.sh daily."
}

case "${1:-}" in
  run)
    [ "$(id -u)" -ne 0 ] || fail "run as the administrator account, not root"
    mountpoint -q "$MOUNT" || { log "vault closed: nothing to do"; exit 0; }
    [ -e "$STATE/.maintenance-lock" ] && { log "maintenance in progress: skipped"; exit 0; }
    [ -e "$MOUNT/.upgrade-in-progress" ] && { log "upgrade in progress: skipped"; exit 0; }
    status=0
    renew_certificate || { log "certificate renewal FAILED"; status=1; }
    backup || { log "backup FAILED"; status=1; }
    restore_test || { log "restore test FAILED"; status=1; }
    versions_check
    exit "$status"
    ;;
  install)
    [ "$(id -u)" -eq 0 ] || fail "run with sudo"
    owner=${SUDO_USER:-}; [ -n "$owner" ] || fail "run through sudo from the administrator account"
    source_dir=${2:-$SOURCE}
    [ -x "$source_dir/infra/server/routine.sh" ] || fail "$source_dir is not a PgMailCryP source folder"
    install_units "$owner" "$source_dir"
    ;;
  remove)
    [ "$(id -u)" -eq 0 ] || fail "run with sudo"
    systemctl disable --now "$UNIT.timer" "$MONITOR.timer" 2>/dev/null || true
    rm -f "/etc/systemd/system/$UNIT.service" "/etc/systemd/system/$UNIT.timer" "/etc/systemd/system/$MONITOR.service" "/etc/systemd/system/$MONITOR.timer"
    systemctl daemon-reload
    log "timers removed"
    ;;
  status)
    systemctl list-timers "$UNIT.timer" "$MONITOR.timer" --no-pager || true
    journalctl -u "$UNIT.service" -n 20 --no-pager 2>/dev/null || true
    ;;
  offsite-setup)
    [ "$(id -u)" -ne 0 ] || fail "run as the administrator account, not root"
    offsite_setup "${2:-}"
    ;;
  alert-setup)
    [ "$(id -u)" -eq 0 ] || fail "run with sudo"
    owner=${SUDO_USER:-}; [ -n "$owner" ] || fail "run through sudo from the administrator account"
    url=${2:-}; heartbeat=${3:-}
    [[ "$url" =~ ^https://[A-Za-z0-9._~:/?#@!\$\&\'()*+,\;=%-]+$ ]] || fail "usage: routine.sh alert-setup https://ntfy.sh/A-LONG-RANDOM-TOPIC [https://hc-ping.com/UUID]"
    [ -z "$heartbeat" ] || [[ "$heartbeat" =~ ^https://[A-Za-z0-9._~:/?#@!\$\&\'()*+,\;=%-]+$ ]] || fail "the heartbeat URL must be https"
    install -d -m 755 /etc/pgmailcryp
    node -e 'const [url, heartbeatUrl] = process.argv.slice(1); process.stdout.write(JSON.stringify(heartbeatUrl ? { url, heartbeatUrl } : { url }) + "\n")' "$url" "$heartbeat" > /etc/pgmailcryp/alert.json
    chown "$owner": /etc/pgmailcryp/alert.json
    chmod 600 /etc/pgmailcryp/alert.json
    sudo -u "$owner" node "$SOURCE/infra/server/doctor.mjs" alert-test || fail "the test alert did not go through"
    log "alerts configured; enable the monitor with: sudo $SOURCE/infra/server/routine.sh install"
    ;;
  *)
    sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'
    exit 1
    ;;
esac
