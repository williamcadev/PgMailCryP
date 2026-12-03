#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Daily upkeep of a PgMailCryP installation kept in the encrypted vault:
# certificate renewal, an encrypted backup, rotation, and an optional copy of
# that (already encrypted) backup to another machine.
#
#   sudo infra/server/routine.sh install [SOURCE]  # daily systemd timer, as the calling user;
#                                         SOURCE: a stable link to the current source folder
#   sudo infra/server/routine.sh remove
#   infra/server/routine.sh run            # what the timer runs; safe to run by hand
#   infra/server/routine.sh status
#
# Nothing runs while the vault is closed. Optional files in MOUNT/keys:
#   cloudflare-acme.token  token limited to Zone → DNS → Edit on the mail zone:
#                          enables unattended DNS-01 renewal
#   offsite-target         one line, e.g. backup@203.0.113.5:pgmailcryp-backups
#   offsite_ed25519        SSH key allowed only to write there
set -euo pipefail
umask 077

MOUNT=${PGMAILCRYP_VAULT_MOUNT:-/srv/pgmailcryp}
KEEP=${PGMAILCRYP_BACKUP_KEEP:-7}
# Physical path: Node runs a script's main block only under its real path.
SOURCE=$(cd "$(dirname "$(readlink -f "$0")")/../.." && pwd -P)
STATE=$MOUNT/state KEYS=$MOUNT/keys BACKUPS=$MOUNT/backups ACME=$MOUNT/keys/acme
UNIT=pgmailcryp-routine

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
    --deploy-hook "node $SOURCE/infra/server/smtp-receive.mjs renew-certificate --state $STATE --smtp-cert \$RENEWED_LINEAGE/fullchain.pem --smtp-key \$RENEWED_LINEAGE/privkey.pem" || return 1
}

backup() {
  mkdir -p "$BACKUPS"
  local output
  output=$BACKUPS/auto-$(date +%Y%m%d-%H%M%S).pgm
  node "$SOURCE/infra/server/maintenance.mjs" backup --state "$STATE" --output "$output" --key-file "$KEYS/recovery.key" || return 1
  [ -s "$output" ] || { log "backup produced no archive"; return 1; }
  # Keep the newest KEEP automatic backups; manual ones are never touched.
  ls -1t "$BACKUPS"/auto-*.pgm | tail -n +"$((KEEP + 1))" | while read -r old; do rm -f -- "$old"; done
  offsite "$output" || return 1
}

offsite() {
  local target_file=$KEYS/offsite-target key=$KEYS/offsite_ed25519
  [ -f "$target_file" ] || { log "no off-site copy configured"; return 0; }
  [ -f "$key" ] || fail "offsite-target is set but $key is missing"
  local target
  target=$(head -1 "$target_file")
  [[ "$target" =~ ^[a-z_][a-z0-9_-]*@[A-Za-z0-9.:-]+:[A-Za-z0-9._/-]+$ ]] || fail "offsite-target must look like user@host:directory"
  # The archive is already encrypted with the recovery key, which never leaves this vault.
  scp -q -i "$key" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$KEYS/offsite_known_hosts" "$1" "$target/" || return 1
  log "off-site copy sent"
}

case "${1:-}" in
  run)
    [ "$(id -u)" -ne 0 ] || fail "run as the administrator account, not root"
    mountpoint -q "$MOUNT" || { log "vault closed: nothing to do"; exit 0; }
    [ -e "$STATE/.maintenance-lock" ] && { log "maintenance in progress: skipped"; exit 0; }
    status=0
    renew_certificate || { log "certificate renewal FAILED"; status=1; }
    backup || { log "backup FAILED"; status=1; }
    exit "$status"
    ;;
  install)
    [ "$(id -u)" -eq 0 ] || fail "run with sudo"
    owner=${SUDO_USER:-}; [ -n "$owner" ] || fail "run through sudo from the administrator account"
    source_dir=${2:-$SOURCE}
    [ -x "$source_dir/infra/server/routine.sh" ] || fail "$source_dir is not a PgMailCryP source folder"
    umask 022
    cat > "/etc/systemd/system/$UNIT.service" <<EOF
[Unit]
Description=PgMailCryP daily certificate renewal and encrypted backup
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=$owner
ExecStart=$source_dir/infra/server/routine.sh run
EOF
    cat > "/etc/systemd/system/$UNIT.timer" <<EOF
[Unit]
Description=Daily PgMailCryP upkeep

[Timer]
OnCalendar=*-*-* 04:20
RandomizedDelaySec=20m
Persistent=true

[Install]
WantedBy=timers.target
EOF
    chmod 644 "/etc/systemd/system/$UNIT.service" "/etc/systemd/system/$UNIT.timer"
    systemctl daemon-reload
    systemctl enable --now "$UNIT.timer"
    log "timer installed; runs $source_dir/infra/server/routine.sh daily."
    ;;
  remove)
    [ "$(id -u)" -eq 0 ] || fail "run with sudo"
    systemctl disable --now "$UNIT.timer" 2>/dev/null || true
    rm -f "/etc/systemd/system/$UNIT.service" "/etc/systemd/system/$UNIT.timer"
    systemctl daemon-reload
    log "timer removed"
    ;;
  status)
    systemctl list-timers "$UNIT.timer" --no-pager || true
    journalctl -u "$UNIT.service" -n 20 --no-pager 2>/dev/null || true
    ;;
  *)
    sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
    exit 1
    ;;
esac
