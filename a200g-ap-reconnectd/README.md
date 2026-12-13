# A200G Dual-AP Management Manager (Rust)

This is a separate OpenWrt helper. It does **not** change, restart, replace, or reconfigure DHCP, and it does not modify or restart `capwap-ac`. The CAPWAP C sources, AC session state machine, Echo/heartbeat handlers, AP firmware and AP persistent configuration remain untouched.

## Device identity and address plan

The helper watches only the two fixed MAC addresses:

- AP1: `10:19:65:20:3D:4F` — retains the existing factory management address `192.168.122.1`.
- AP2: `10:19:65:1F:F1:B0` — receives one randomized, persistent address from the configured `192.168.122.240–250` pool.

AP1 is deliberately not sent an IP-change command. This preserves the already-working first AP and its current management/CAPWAP path. AP2 is the only AP whose management address is changed. The allocation is stored on the AC in `/etc/a200g-ap-reconnectd.ap2-ip`; it is stable across AC daemon restarts. The original AP boot script restores `br0` to `192.168.122.1` on AP reboot, so the helper repeats AP2's same assignment when that AP returns.

The default pool must be reserved for AP management and kept outside DHCP dynamic/static allocations. The helper does not inspect, edit, restart or replace DHCP. Change the pool in the root-only configuration only after confirming it is unused in the management VLAN. The current helper allocation `.245` is read from the AC-side assignment file and is not re-randomized on each restart.

## How MAC targeting works when both APs initially use .1

An IP-to-MAC ARP row alone cannot reliably distinguish two devices that claim the same IPv4 address. The helper therefore:

1. Reads `/proc/net/arp` and recognizes only exact matches for the two configured AP MACs. It never enumerates or scans the subnet.
2. Uses AP2's current ARP-resolved IP as the Telnet destination. For the field-observed case `192.168.122.110 -> 10:19:65:1f:f1:b0`, it connects directly through the existing ARP mapping without creating a permanent neighbor override; it does not assume AP2 is still at `.1`.
3. Treats `bridge fdb show` as optional diagnostic enhancement only. A missing `bridge` command, a non-zero exit, or an empty FDB (such as a routed `eth0.2` VLAN) does not block ARP processing.
4. Enters AP2's `debugshell`, verifies that `ifconfig br0` matches the ARP-resolved current IP, then sends `ifconfig br0 <assigned-IP> up`. It pins the chosen target IP to AP2's exact MAC and verifies the new address by Telnet read-back.
5. When AP2 is still on the shared factory `.1`, the helper uses a temporary MAC-specific neighbor entry for AP2 and restores `.1` to AP1 immediately after the address command. For a unique current IP such as `.110`, AP1's `.1` mapping is not touched.
6. Refuses the change if the configured target IP or current IP is mapped to an unexpected MAC, if AP2 reports an unexpected `br0` address, or if MAC-directed neighbor setup fails.

The AP command is grounded in the original A200G V100R005 `/etc/rc` startup script, which itself brings up the management bridge with `ifconfig br0 192.168.122.1 up`. The helper changes only the live interface address; the AP firmware/startup files and persistent CMO are not modified. On reboot, the vendor boot script may return to .1. In an ARP-only routed-VLAN topology with two devices claiming .1, automatic rediscovery after reboot depends on `/proc/net/arp` exposing the AP2 MAC for the current address. If ARP only shows AP1 for .1, this version deliberately does not guess or temporarily divert AP1's address; reboot recovery then remains unverified and needs a separate safe discovery method.

## Runtime AC discovery setting

After AP management reachability is verified, the helper preserves the previous runtime CMO bootstrap:

```sh
debugshell
cm get_val 254 acinfo
cm set_val 254 acinfo "1;192.168.122.2;"
cm get_val 254 acinfo
```

It writes only volatile OID 254 when the value is absent or incorrect. It never writes OID 0 and never runs `cm save`.

## Configuration

`config/a200g-ap-reconnectd.conf` is installed root-readable only. Important fields:

- `management_interface`: AC-side L3 interface for the AP management subnet; defaults to `eth0.2`. This may be a routed VLAN rather than a Linux bridge port; the helper no longer requires it to have an FDB.
- `management_ip_start/end`: reserved randomized pool; defaults to octets 240–250.
- `assignment_file`: persistent helper-side AP2 address mapping on the AC.
- `ip_bin`: iproute2 binary used only for MAC-specific neighbor entries.

Telnet credentials remain in plaintext in the root-only config. Keep TCP/23 restricted to the AP management network.

## Build

```sh
cargo test
cargo build --release
```

MIPS target build requires the matching ImmortalWrt SDK linker and Rust standard library:

```sh
CROSS_COMPILE=mipsel-openwrt-linux-musl- make target
```

## Staging acceptance

1. Confirm the configured management interface is the AC L3 interface that reaches `192.168.122.0/24`; it may be a standalone routed VLAN such as `eth0.2`.
2. Confirm `/proc/net/arp` includes AP2's exact MAC. For the current field state, expect `192.168.122.110 -> 10:19:65:1f:f1:b0`. No FDB or bridge command is required for this path.
3. Confirm AP2 Telnet is reachable at the ARP-resolved current IP (.110 in the current field state) and `ifconfig br0` reports that same IP.
4. Confirm the helper changes AP2 from its ARP-resolved current IP to its already-persisted assignment (.245 in the current field state), then reads back the new `br0` address.
5. Confirm AP1's `.1` neighbor mapping and existing Telnet/CAPWAP session remain untouched during the unique-IP (.110) migration.
6. Confirm runtime OID 254 read-back; confirm OID 0 and `cm save` are never used.
7. Confirm Discovery -> Join -> Configure after AP2's address change using AC logs/PCAP.
8. Separately test AP2 physical reboot. If the vendor script restores .1 but ARP does not expose AP2's MAC for .1, this version will fail closed rather than divert AP1; do not claim automatic reboot recovery until the real topology passes this test.
9. Confirm no DHCP config/process is modified and AC PID/session state is not intentionally restarted.

**Validation boundary:** source changes and host/unit tests do not prove the router's neighbor manipulation or AP Telnet/IP transition. The real AP staging test must verify the MAC-directed .1 connection, AP2's address read-back, AP1 session continuity, and subsequent CAPWAP re-join before deployment.
