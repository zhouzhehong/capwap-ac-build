#!/bin/sh
set -eu

die() {
    echo "[ERROR] $*" >&2
    exit 1
}

[ "$(id -u)" = "0" ] || die "run as root"
BACKUP=${1:-}
[ -n "$BACKUP" ] || die "usage: $0 /root/a200g-ap-reconnectd-backups/YYYYMMDD_HHMMSS"
[ -f "$BACKUP/state.txt" ] || die "backup state file not found: $BACKUP/state.txt"

SERVICE="/etc/init.d/a200g-ap-reconnectd"
if [ -x "$SERVICE" ]; then
    "$SERVICE" stop >/dev/null 2>&1 || true
fi

while IFS='|' read -r status target; do
    [ -n "$status" ] || continue
    rel=${target#/}
    case "$status" in
        present)
            [ -f "$BACKUP/$rel" ] || die "backup file missing: $BACKUP/$rel"
            mkdir -p "$(dirname "$target")"
            cp -p "$BACKUP/$rel" "$target"
            ;;
        missing)
            rm -f "$target"
            ;;
        *)
            die "invalid backup state entry: $status|$target"
            ;;
    esac
done < "$BACKUP/state.txt"

sync
echo "[OK] Previous helper files and AP2 assignment state were restored from $BACKUP."
echo "[INFO] Service was left stopped; review and start it manually if appropriate."
