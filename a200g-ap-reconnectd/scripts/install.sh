#!/bin/sh
set -eu

die() {
    echo "[ERROR] $*" >&2
    exit 1
}

[ "$(id -u)" = "0" ] || die "run as root"
PACKAGE_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

BIN_SRC="$PACKAGE_ROOT/usr/sbin/a200g-ap-reconnectd"
CONF_SRC="$PACKAGE_ROOT/etc/a200g-ap-reconnectd.conf"
INIT_SRC="$PACKAGE_ROOT/etc/init.d/a200g-ap-reconnectd"

[ -s "$BIN_SRC" ] || die "package binary is missing: $BIN_SRC"
[ -s "$CONF_SRC" ] || die "package config is missing: $CONF_SRC"
[ -s "$INIT_SRC" ] || die "package init script is missing: $INIT_SRC"

BACKUP_ROOT="/root/a200g-ap-reconnectd-backups"
STAMP=$(date +%Y%m%d_%H%M%S)
BACKUP="$BACKUP_ROOT/$STAMP"
mkdir -p "$BACKUP"

save_one() {
    target="$1"
    rel=${target#/}
    if [ -f "$target" ]; then
        mkdir -p "$BACKUP/$(dirname "$rel")"
        cp -p "$target" "$BACKUP/$rel"
        printf 'present|%s\n' "$target" >> "$BACKUP/state.txt"
    else
        printf 'missing|%s\n' "$target" >> "$BACKUP/state.txt"
    fi
}

SERVICE="/etc/init.d/a200g-ap-reconnectd"
if [ -x "$SERVICE" ]; then
    "$SERVICE" stop >/dev/null 2>&1 || true
fi

save_one "/usr/sbin/a200g-ap-reconnectd"
save_one "/etc/a200g-ap-reconnectd.conf"
save_one "/etc/init.d/a200g-ap-reconnectd"
save_one "/etc/a200g-ap-reconnectd.ap2-ip"

mkdir -p /usr/sbin /etc/init.d /etc
cp "$BIN_SRC" /usr/sbin/a200g-ap-reconnectd
chmod 0755 /usr/sbin/a200g-ap-reconnectd
cp "$INIT_SRC" /etc/init.d/a200g-ap-reconnectd
chmod 0755 /etc/init.d/a200g-ap-reconnectd

if [ ! -f /etc/a200g-ap-reconnectd.conf ]; then
    cp "$CONF_SRC" /etc/a200g-ap-reconnectd.conf
fi
chmod 0600 /etc/a200g-ap-reconnectd.conf

sync

echo "[OK] Installed a200g-ap-reconnectd."
echo "[INFO] Existing config and AP2 assignment were preserved."
echo "[INFO] Backup: $BACKUP"
echo "[INFO] Service was NOT started or enabled."
echo "[NEXT] Inspect config, then run: /etc/init.d/a200g-ap-reconnectd enable"
echo "[NEXT] Start only after staging checks: /etc/init.d/a200g-ap-reconnectd start"
