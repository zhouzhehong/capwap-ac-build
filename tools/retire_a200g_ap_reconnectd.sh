#!/bin/sh
# Two-stage retirement of the legacy standalone Rust AP2 helper.
# Run "stop" before starting the dual-AP C AC; run "purge" only after the
# C AC has been restarted and both APs have been verified.
set -eu

ACTION=${1:-}
case "$ACTION" in
    stop|purge) ;;
    *) echo "usage: $0 stop|purge" >&2; exit 2 ;;
esac

ROOTFS=${ROOTFS:-/}
case "$ROOTFS" in
    /) ;;
    *) ROOTFS=${ROOTFS%/} ;;
esac

INIT="$ROOTFS/etc/init.d/a200g-ap-reconnectd"
RC_DIR="$ROOTFS/etc/rc.d"
BIN="$ROOTFS/usr/sbin/a200g-ap-reconnectd"
CONF="$ROOTFS/etc/a200g-ap-reconnectd.conf"
NAME="a200g-ap-reconnectd"

if [ "$ROOTFS" = "/" ] && [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: run as root" >&2
    exit 1
fi

# Stop and disable through the exact legacy procd init script, if installed.
if [ -e "$INIT" ]; then
    if [ ! -x "$INIT" ]; then
        echo "ERROR: legacy helper init script exists but is not executable: $INIT" >&2
        exit 1
    fi
    "$INIT" stop || { echo "ERROR: failed to stop $NAME; keeping its files" >&2; exit 1; }
    "$INIT" disable || { echo "ERROR: failed to disable $NAME; keeping its files" >&2; exit 1; }
fi

# Require a process check before treating stop as successful or deleting files.
if ! command -v pidof >/dev/null 2>&1; then
    echo "ERROR: pidof is unavailable; cannot verify that $NAME has stopped" >&2
    exit 1
fi
if pidof "$NAME" >/dev/null 2>&1; then
    echo "ERROR: $NAME is still running; keeping its executable/config" >&2
    exit 1
fi

# Remove only the known service enablement links.
for link in "$RC_DIR"/S??a200g-ap-reconnectd "$RC_DIR"/K??a200g-ap-reconnectd; do
    [ -L "$link" ] && rm -f "$link"
done

if [ "$ACTION" = "stop" ]; then
    echo "OK: legacy Rust AP reconnect daemon stopped and disabled; files kept for rollback."
    exit 0
fi

# Purge only after the dual-AP C AC has been tested by the operator.
rm -f "$INIT" "$BIN" "$CONF"
for link in "$RC_DIR"/S??a200g-ap-reconnectd "$RC_DIR"/K??a200g-ap-reconnectd; do
    [ ! -L "$link" ] || { echo "ERROR: legacy service enablement link remains: $link" >&2; exit 1; }
done
[ ! -e "$INIT" ] || { echo "ERROR: legacy init script remains" >&2; exit 1; }
[ ! -e "$BIN" ] || { echo "ERROR: legacy daemon binary remains" >&2; exit 1; }
[ ! -e "$CONF" ] || { echo "ERROR: legacy daemon config remains" >&2; exit 1; }
if pidof "$NAME" >/dev/null 2>&1; then
    echo "ERROR: $NAME reappeared after removal" >&2
    exit 1
fi

echo "OK: legacy Rust AP reconnect daemon stopped, disabled, and removed."