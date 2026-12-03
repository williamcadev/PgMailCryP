#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Encrypted storage for one PgMailCryP installation: a LUKS2 file holding the
# state directory, Stalwart's data and the backup recovery key. It is never
# opened at boot: after a restart the administrator unlocks it over SSH, and
# until then the services fail closed on an empty, immutable mount point.
#
#   sudo infra/server/vault.sh create [SIZE_GIB]   # asks for a new passphrase
#   sudo infra/server/vault.sh unlock              # asks for it, then starts services
#   sudo infra/server/vault.sh lock                # stops services, closes the vault
#   sudo infra/server/vault.sh status
#   sudo infra/server/vault.sh encrypt-swap        # swap with a new random key per boot
#
# Layout once unlocked: MOUNT/state (--state), MOUNT/volumes (--volume-dir),
# MOUNT/keys (recovery key). The passphrase is typed by the administrator on
# the terminal; it is never an argument, a file or a log line.
set -euo pipefail
umask 077

VAULT_FILE=${PGMAILCRYP_VAULT_FILE:-/srv/pgmailcryp.vault}
MOUNT=${PGMAILCRYP_VAULT_MOUNT:-/srv/pgmailcryp}
NAME=${PGMAILCRYP_VAULT_NAME:-pgmailcryp-vault}
OWNER=${SUDO_USER:-}

fail() { echo "vault: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || fail "run with sudo"
command -v cryptsetup >/dev/null || fail "cryptsetup is missing: sudo apt install cryptsetup"

compose() {
  local file="$MOUNT/state/compose.json"
  [ -f "$file" ] || return 0
  [ -n "$OWNER" ] || fail "run through sudo from the administrator account"
  sudo -u "$OWNER" docker compose -f "$file" "$@"
}
opened() { [ -e "/dev/mapper/$NAME" ]; }
mounted() { mountpoint -q "$MOUNT"; }

# An unmounted mount point must refuse writes, so Docker cannot create an
# empty state there and start services without their data.
seal_mount_point() {
  mkdir -p "$MOUNT"
  mounted && return 0
  [ -z "$(ls -A "$MOUNT")" ] || fail "$MOUNT is not empty while the vault is closed; inspect it before continuing"
  lsattr -d "$MOUNT" | cut -d' ' -f1 | grep -q i && return 0
  chmod 700 "$MOUNT"
  chattr +i "$MOUNT"
}

open_and_mount() {
  opened || cryptsetup open --type luks2 "$VAULT_FILE" "$NAME"
  mounted || mount -o nodev,nosuid "/dev/mapper/$NAME" "$MOUNT"
}

case "${1:-}" in
  create)
    size=${2:-20}
    [[ "$size" =~ ^[0-9]+$ ]] && [ "$size" -ge 2 ] || fail "size in GiB, at least 2"
    [ -n "$OWNER" ] || fail "run through sudo from the administrator account"
    # The passphrase is typed twice on a terminal, never piped: use ssh -t.
    [ -t 0 ] || fail "create needs an interactive terminal (connect with ssh -t)"
    [ ! -e "$VAULT_FILE" ] || fail "$VAULT_FILE already exists; refusing to overwrite it"
    opened && fail "/dev/mapper/$NAME is already open"
    mkdir -p "$(dirname "$VAULT_FILE")"
    seal_mount_point
    fallocate -l "${size}G" "$VAULT_FILE"
    chmod 600 "$VAULT_FILE"
    echo "Choose the vault passphrase. Without it, this installation's data is unrecoverable."
    if ! cryptsetup luksFormat --type luks2 --pbkdf argon2id --verify-passphrase "$VAULT_FILE"; then
      rm -f "$VAULT_FILE"; fail "vault not created"
    fi
    echo "Unlock it once to prepare its file system:"
    cryptsetup open --type luks2 "$VAULT_FILE" "$NAME"
    mkfs.ext4 -q -L pgmailcryp "/dev/mapper/$NAME"
    mount -o nodev,nosuid "/dev/mapper/$NAME" "$MOUNT"
    install -d -m 700 -o "$OWNER" -g "$(id -gn "$OWNER")" "$MOUNT" "$MOUNT/state" "$MOUNT/volumes" "$MOUNT/keys"
    echo "Vault created and open at $MOUNT."
    ;;
  unlock)
    [ -f "$VAULT_FILE" ] || fail "no vault at $VAULT_FILE"
    seal_mount_point
    open_and_mount
    echo "Vault open at $MOUNT."
    compose up -d
    ;;
  lock)
    if mounted; then
      compose stop -t 40
      umount "$MOUNT"
    fi
    opened && cryptsetup close "$NAME"
    seal_mount_point
    echo "Vault closed. The services stay stopped until: sudo $0 unlock"
    ;;
  status)
    if opened && mounted; then echo "open at $MOUNT"; compose ps --format '{{.Service}}={{.Status}}'
    elif opened; then echo "unlocked but not mounted"
    else echo "closed"; fi
    ;;
  encrypt-swap)
    grep -q '^cryptswap ' /etc/crypttab 2>/dev/null && { echo "Swap is already encrypted."; exit 0; }
    device=$(awk 'NR > 1 && $2 == "partition" { print $1; exit }' /proc/swaps)
    [ -n "$device" ] || fail "no swap partition in use"
    partuuid=$(blkid -s PARTUUID -o value "$device")
    [ -n "$partuuid" ] || fail "swap partition has no PARTUUID"
    uuid=$(blkid -s UUID -o value "$device" || true)
    cp -p /etc/fstab "/etc/fstab.before-cryptswap"
    swapoff "$device"
    # Old swapped memory was written in clear: ask the SSD to drop those blocks.
    blkdiscard "$device" 2>/dev/null || echo "Note: this disk did not accept a discard; old swap blocks are overwritten only as they are reused."
    # The random key changes at each boot: swapped memory never survives a restart.
    echo "cryptswap PARTUUID=$partuuid /dev/urandom swap,cipher=aes-xts-plain64,size=512" >> /etc/crypttab
    sed -i -E "/^[^#].*[[:space:]]swap[[:space:]]/s/^/# before cryptswap: /" /etc/fstab
    echo "/dev/mapper/cryptswap none swap sw 0 0" >> /etc/fstab
    # Resuming from an encrypted random-key swap is impossible: disable it.
    if [ -n "$uuid" ] && grep -rqs "$uuid" /etc/initramfs-tools/conf.d/; then
      echo "RESUME=none" > /etc/initramfs-tools/conf.d/resume
      update-initramfs -u >/dev/null
    fi
    systemctl daemon-reload
    cryptdisks_start cryptswap
    swapon /dev/mapper/cryptswap
    echo "Swap encrypted with a random key per boot. Previous /etc/fstab kept as /etc/fstab.before-cryptswap."
    ;;
  *)
    sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
    exit 1
    ;;
esac
