# A200G AP Runtime Reconnect Manager (Rust)

This is a separate OpenWrt helper. It deliberately does **not** modify or restart
`capwap-ac`; the existing AC, Echo, heartbeat, Discovery/Join/Configure state
machine and session code remain untouched.

## Exact behavior

The C AC's in-process `A200GBootstrap` exclusively owns AP 1
(`10:19:65:20:3D:4F`). This Rust helper therefore watches AP 2 only:
`10:19:65:1F:F1:B0`. The split is deliberate: the two managers must never
open concurrent Telnet sessions or write runtime OID 254 on the same AP.
The C Mini AP DHCP service remains a separate MAC-pinned DHCP path and is not
a second Telnet manager.

Every second it reads Linux bridge FDB entries (`bridge fdb show`) and the
kernel ARP table (`/proc/net/arp`). It matches only AP 2's exact MAC address,
obtains only its current IPv4 address(es) from exact MAC rows in the kernel
ARP table, and probes TCP/23 only on those addresses. It will not use a stale
remembered IP if the MAC-to-IP mapping disappears. It does not perform ping
sweeps, subnet scans, or arbitrary IP probing.

When AP 2's Telnet service becomes reachable, the daemon opens TCP/23 and
re-reads the kernel ARP table for that exact IPv4 address. It sends no username,
password, or CMO command unless the current neighbor MAC still equals AP 2's
configured MAC. If the mapping changed or is missing, the connection is closed
and retried later. This check narrows the ARP-snapshot/connect race; because
normal TCP connects by IPv4 rather than pinning an Ethernet destination, the
helper is intended for AP 2's current unique management address, not for two
APs sharing one management IPv4.

After the MAC check succeeds, the daemon logs in, executes `debugshell`, waits
for the underlying Unix-shell prompt, and only then runs the CMO commands. The
ordinary H3C CLI prompt is not accepted as proof that `debugshell` has been
entered.

```sh
debugshell
cm get_val 254 acinfo
```

If the output already contains `1;192.168.122.2;`, it does nothing. Otherwise
it runs exactly:

```sh
cm set_val 254 acinfo "1;192.168.122.2;"
cm get_val 254 acinfo
```

All three `cm` commands run inside the same debugshell session. If entering
`debugshell` fails or its Unix-shell prompt is not observed, the daemon does
not issue any OID command and retries later.

It marks the AP handled only after the read-back is correct. Failures retry
once per configured retry interval. While the AP remains online it performs a
read-only runtime-value check every 30 seconds; this catches the documented
case where the AC restarts and the AP clears runtime OID 254 without restarting
its Telnet service. It writes only if the value is empty/incorrect. A detected
Telnet outage resets that AP's state, so the next boot is handled again. The two
APs have independent state.

**Safety restrictions:**

- OID 254 only (runtime CMO).
- Never writes OID 0.
- Never runs `cm save`.
- Never starts/stops/restarts the AC process.
- Never changes AP IP, bridge, gateway, radio, or WLAN configuration.

## Files

- `src/main.rs`: standard-library-only Rust daemon; no external Cargo crates.
- `config/a200g-ap-reconnectd.conf`: root-only runtime configuration.
- `files/etc/init.d/a200g-ap-reconnectd`: OpenWrt `procd` service.
- `Makefile`: host tests/build and MIPS target build entry points.

## Build

Host:

```sh
cargo test
cargo build --release
```

OpenWrt MT7628 / MIPS little-endian target (requires a Rust standard library
for `mipsel-unknown-linux-musl` and the matching OpenWrt SDK linker):

```sh
CROSS_COMPILE=mipsel-openwrt-linux-musl- make target
```

## Install (after a successful target build and staging validation)

Install the binary and config to a test/staging location first. For a final
service installation, ensure the AP credentials are correct and protect the
config file (`chmod 600`) because Telnet credentials are stored in plaintext.
Then install:

```sh
install -m 0755 target/mipsel-unknown-linux-musl/release/a200g-ap-reconnectd /usr/sbin/a200g-ap-reconnectd
install -m 0600 config/a200g-ap-reconnectd.conf /etc/a200g-ap-reconnectd.conf
install -m 0755 files/etc/init.d/a200g-ap-reconnectd /etc/init.d/a200g-ap-reconnectd
/etc/init.d/a200g-ap-reconnectd enable
/etc/init.d/a200g-ap-reconnectd start
```

The helper needs `/usr/sbin/bridge`, access to `/proc/net/arp`, TCP reachability
to AP management port 23, and the documented AP Telnet credentials. Keep
Telnet restricted to the AP management LAN; Telnet is plaintext.

## Staging acceptance

1. Verify `bridge fdb show` displays each target MAC when that AP is connected.
2. Verify `/proc/net/arp` maps that same MAC to the AP's current management IPv4.
3. Verify TCP/23 becomes reachable after the AP finishes booting.
4. With AP runtime OID 254 empty, start this helper and confirm a single
   `cm set_val 254 acinfo "1;192.168.122.2;"` plus successful read-back.
5. With OID 254 already correct, restart the helper and confirm no `set_val`.
6. Power-cycle each AP separately; confirm only that AP is handled, the other
   AP's CAPWAP session is unaffected, and the AC PID never changes.
7. Confirm AC log/PCAP shows Discovery -> Join -> Configure after the command.
8. Confirm no OID 0 write and no `cm save` in the Telnet session/log.

The manager does not infer CAPWAP success from successful Telnet writes. The AP
must still be verified on the AC packet capture and session log.
