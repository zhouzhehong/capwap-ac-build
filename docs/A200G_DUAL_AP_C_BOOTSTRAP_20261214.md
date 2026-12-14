# A200G dual-AP C bootstrap migration — 2026-12-14

## Scope

The AP2 runtime OID 254 acinfo bootstrap has been moved from the standalone Rust daemon into the existing in-process C A200GBootstrap module. AP1 and AP2 now share one C implementation while retaining independent endpoint, MAC identity, Echo health, Run-state guard, and retry execution.

## Fixed endpoints

| AP | IPv4 | Hardware MAC |
|---|---|---|
| AP1 | 192.168.122.1 | 10:19:65:20:3d:4f |
| AP2 | 192.168.122.245 | 10:19:65:1f:f1:b0 |

AP2's IPv4 is the fixed lease already configured by the in-process Mini AP DHCP responder. Before any Telnet credentials or CMO commands are sent, C verifies the current /proc/net/arp entry for that endpoint against its exact configured MAC. No subnet scan or remembered-IP fallback is used.

## CAPWAP session identity

The existing C CAPWAP session identity remains the AP's six-byte hardware MAC. A successfully parsed Echo refreshes only the matching AP's Echo state; a Run-state session belonging to one MAC does not suppress recovery for the other MAC. IP/UDP remains the transport, not the session identity.

## Runtime safety

- Only runtime OID 254 acinfo is read or written.
- The command path enters debugshell, reads before writing, and verifies by read-back.
- No OID 0 write and no cm save.
- Telnet connect/read/write operations retain bounded timeouts and retry cooldowns.
- AP1 and AP2 use separate worker state so one unavailable Telnet endpoint does not block the other.

## Validation boundary

The AP1/AP2 localhost Telnet regression, static integration checker, ASan, and UBSan are run in the build workflow. MIPS target compilation and the two RFC binary builds are checked by CI. These checks do not replace physical testing of both APs, including independent and simultaneous cold boot, AP reboot, AC reboot, and CAPWAP Join/Run/Echo behavior.

The separate a200g-ap-reconnectd Rust daemon and its dedicated build/test workflows are removed after the C migration so there is one bootstrap owner for both APs.

## Retiring the old on-device Rust service

Removing the Rust source/build workflow from this branch does not by itself uninstall a Rust daemon that was already installed on an AC. Use the script in two stages so the old Rust helper never races the new C bootstrap:

1. After installing the new C binary but **before starting/restarting the new C AC**, run `sh tools/retire_a200g_ap_reconnectd.sh stop` as root. This stops and disables the legacy service and removes its rc.d enablement links, but deliberately keeps the executable, configuration, and init script for rollback.
2. Start/restart the new C AC and verify both APs independently reach CAPWAP Run/Echo, including after AP and AC restarts.
3. Only after that verification, run `sh tools/retire_a200g_ap_reconnectd.sh purge` as root to remove the old helper's files.

The script targets only the legacy paths established by the former helper's init script and install instructions:

- `/etc/init.d/a200g-ap-reconnectd` and its `S??` / `K??` rc.d links;
- `/usr/sbin/a200g-ap-reconnectd`;
- `/etc/a200g-ap-reconnectd.conf`.

Both modes require `pidof` to verify the process is gone. If the service cannot be stopped, is still running, or process verification is unavailable, the script fails closed and preserves the executable/configuration.
