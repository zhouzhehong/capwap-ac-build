# A200G Dual-AP Management Manager (Rust)

This is a separate OpenWrt helper for the two known A200G APs. It does not modify or restart DHCP, and it does not start, stop, or restart `capwap-ac`. The CAPWAP Echo/critical-session timer belongs to the AC C state machine and is not changed by this helper.

## Fixed AP identities and address plan

- AP1: `10:19:65:20:3D:4F` — retains `192.168.122.1`.
- AP2: `10:19:65:1F:F1:B0` — receives one AC-side persistent assignment from `192.168.122.240–250` (the field allocation is currently `.245`).

The assigned address is stored on the AC in `/etc/a200g-ap-reconnectd.ap2-ip`; daemon restarts do not randomize it. The A200G has now been observed restoring `br0` to `.1` during a CAPWAP configuration re-application without rebooting. This helper therefore reconciles AP2's live address independently every 3 seconds by default, instead of checking it only with the slower OID 254 timer.

**This is runtime self-healing, not AP-side nonvolatile persistence.** This version does not edit `atom.txt`, flash, or the AP's persistent CMO. A later AP-firmware persistence change must be based on a verified `atom.txt` format and startup read/write path; do not infer that format from the runtime rollback alone.

## Discovery and duplicate factory address handling

The helper watches only the two fixed MAC addresses. It does not enumerate or scan the subnet.

1. It reads `/proc/net/arp` and selects only rows whose MAC exactly equals AP1 or AP2.
2. `bridge fdb show` is optional diagnostic information. A missing `bridge` applet, empty FDB, or routed VLAN such as `eth0.2` does not block ARP discovery.
3. When AP2 has a unique address such as the field-observed `.110`, the helper connects directly to that ARP-resolved address.
4. When AP2 returns to the shared factory `.1`, the helper can install a temporary `.1 -> AP2 MAC` neighbor mapping through the kernel's Linux `NETLINK_ROUTE / RTM_NEWNEIGH` API. It does **not** execute `ip neigh replace`, `ip neigh add`, or any external `ip` command. This works even when the BusyBox `ip` applet lacks those subcommands.
5. Before changing `br0`, the helper reads `ifconfig br0` and checks the reported hardware MAC is exactly AP2's MAC. It refuses the address write if the Telnet endpoint does not identify itself as AP2.
6. After AP2 leaves `.1`, the helper restores `.1 -> AP1 MAC`, installs the AP2 target neighbor mapping, then verifies both AP2's hardware MAC and exact target IPv4 address from a new Telnet session.
7. On cold start, if AP2 has no exact-MAC ARP row (for example, AP1 was the last device learned at duplicate `.1`), the helper may briefly test only that known factory address through a temporary AP2 MAC mapping. This probe is limited to once per 60 seconds by default, uses a 3-second Telnet verification timeout, checks the AP's own `br0` MAC, and restores AP1's `.1` mapping immediately when AP2 is not verified. The temporary override can briefly divert AC-originated management/control packets for AP1 during that short probe window; this is the unavoidable tradeoff when both APs claim the same IPv4 address and the AC has no separate L2 lookup utility. No other addresses are scanned.

The rtnetlink implementation operates on one address and one configured interface (`eth0.2`) at a time. It requires root privileges and kernel NETLINK_ROUTE support, both normal Linux networking facilities; it does not require the `bridge` or `ip` utility to implement neighbor replacement.

## Runtime CAPWAP bootstrap

After the address is reachable, the helper enters the AP's `debugshell` and checks/writes only volatile OID 254:

```sh
debugshell
cm get_val 254 acinfo
cm set_val 254 acinfo "1;192.168.122.2;"
cm get_val 254 acinfo
```

It never writes OID 0 and never runs `cm save`.

## Configuration

The root-only configuration is `/etc/a200g-ap-reconnectd.conf`.

- `management_interface`: AC L3 interface reaching `192.168.122.0/24`; the field topology uses standalone routed VLAN `eth0.2`.
- `management_ip_start/end`: reserved AP2 pool, default octets 240–250.
- `assignment_file`: persistent AC-side AP2 address mapping.
- `address_check_interval_seconds`: AP2 live-address reconciliation period, default 3 seconds (allowed 1–60).
- `factory_probe_interval_seconds`: rate limit for the one-address, MAC-directed cold-start fallback at `.1`, default 60 seconds (allowed 15–600).
- `runtime_check_interval_seconds`: slower OID 254 audit period, default 30 seconds.

For upgrade compatibility, an older config containing `ip_bin = "/sbin/ip"` is accepted but ignored. New reference configs omit it. Telnet credentials remain in the root-only config (mode 0600).

## Build

```sh
cargo test
cargo build --release
```

MIPS target build uses the matching ImmortalWrt SDK linker and Rust standard library:

```sh
CROSS_COMPILE=mipsel-openwrt-linux-musl- make target
```

## Staging acceptance

1. Reserve the AP2 address pool outside all DHCP dynamic/static allocations.
2. Confirm `eth0.2` is the AC's L3 interface to the AP management subnet.
3. Confirm AP2's actual management MAC is `10:19:65:1f:f1:b0` and that `ifconfig br0` reports that MAC in its `HWaddr` field. If not, the helper deliberately refuses to change the address.
4. With AP2 at `.110`, verify direct ARP/Telnet detection and migration to the saved `.245`.
5. With AP2 returning to `.1` after configuration re-application, verify the 3-second reconciliation locates AP2 by MAC, returns it to `.245`, and restores `.1` to AP1.
6. Verify the AP2 target mapping and AP1 factory mapping in `/proc/net/arp`; verify both AP MAC/IP pairs using Telnet `ifconfig br0`.
7. Verify runtime OID 254 read-back. Confirm OID 0 and `cm save` are never used.
8. Verify Discovery → Join → Configure after each AP2 address correction. The helper does not itself fix the CAPWAP Echo/critical timer.
9. Test AP and AC cold boot separately. Do not mark address recovery fully validated until the physical device passes it.

**Validation boundary:** host Rust tests, static checks, MIPS compilation and ELF inspection can validate the source/build, not the AP's real `ifconfig` formatting, rtnetlink behavior on this kernel, address re-application timing, AP1 continuity, or CAPWAP session behavior. Those still require field validation.
