#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
RETIRE="$ROOT/tools/retire_a200g_ap_reconnectd.sh"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/a200g-rust-retire-test.XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

mkdir -p "$TMP/bin" "$TMP/empty"
cat > "$TMP/bin/pidof" <<'PIDOF'
#!/bin/sh
[ "${PIDOF_ACTIVE:-0}" = "1" ]
PIDOF
chmod 755 "$TMP/bin/pidof"

make_fixture() {
    root=$1
    mkdir -p "$root/etc/init.d" "$root/etc/rc.d" "$root/usr/sbin" "$root/etc"
    cat > "$root/etc/init.d/a200g-ap-reconnectd" <<'SERVICE'
#!/bin/sh
printf '%s\n' "$1" >> "$SERVICE_LOG"
SERVICE
    chmod 755 "$root/etc/init.d/a200g-ap-reconnectd"
    : > "$root/usr/sbin/a200g-ap-reconnectd"
    : > "$root/etc/a200g-ap-reconnectd.conf"
    ln -s ../init.d/a200g-ap-reconnectd "$root/etc/rc.d/S96a200g-ap-reconnectd"
    ln -s ../init.d/a200g-ap-reconnectd "$root/etc/rc.d/K10a200g-ap-reconnectd"
}

GOOD="$TMP/good"
make_fixture "$GOOD"
export PATH="$TMP/bin:$PATH" SERVICE_LOG="$TMP/service.log" ROOTFS="$GOOD"
sh "$RETIRE" stop > "$TMP/stop.out"
grep -qx stop "$TMP/service.log"
grep -qx disable "$TMP/service.log"
[ -e "$GOOD/etc/init.d/a200g-ap-reconnectd" ]
[ -e "$GOOD/usr/sbin/a200g-ap-reconnectd" ]
[ -e "$GOOD/etc/a200g-ap-reconnectd.conf" ]
[ ! -L "$GOOD/etc/rc.d/S96a200g-ap-reconnectd" ]
[ ! -L "$GOOD/etc/rc.d/K10a200g-ap-reconnectd" ]
grep -q 'files kept for rollback' "$TMP/stop.out"

# After the C AC has been checked, purge removes the stopped helper's files.
: > "$SERVICE_LOG"
sh "$RETIRE" purge > "$TMP/purge.out"
grep -qx stop "$SERVICE_LOG"
grep -qx disable "$SERVICE_LOG"
[ ! -e "$GOOD/etc/init.d/a200g-ap-reconnectd" ]
[ ! -e "$GOOD/usr/sbin/a200g-ap-reconnectd" ]
[ ! -e "$GOOD/etc/a200g-ap-reconnectd.conf" ]
grep -q 'stopped, disabled, and removed' "$TMP/purge.out"

ACTIVE="$TMP/active"
make_fixture "$ACTIVE"
: > "$SERVICE_LOG"
if ROOTFS="$ACTIVE" PIDOF_ACTIVE=1 sh "$RETIRE" purge > "$TMP/active.out" 2>&1; then
    echo 'FAIL: retirement accepted a still-running legacy daemon' >&2
    exit 1
fi
[ -e "$ACTIVE/usr/sbin/a200g-ap-reconnectd" ]
[ -e "$ACTIVE/etc/a200g-ap-reconnectd.conf" ]
grep -q 'still running' "$TMP/active.out"

NO_PIDOF="$TMP/no-pidof"
make_fixture "$NO_PIDOF"
if ROOTFS="$NO_PIDOF" PATH="$TMP/empty" /bin/sh "$RETIRE" purge > "$TMP/no-pidof.out" 2>&1; then
    echo 'FAIL: retirement proceeded without pidof verification' >&2
    exit 1
fi
[ -e "$NO_PIDOF/usr/sbin/a200g-ap-reconnectd" ]
grep -q 'pidof is unavailable' "$TMP/no-pidof.out"

sh -n "$RETIRE"
echo 'PASS: two-stage legacy Rust helper stop/disable/purge; active-process and missing-pidof fail-closed guards'