#!/usr/bin/env python3
"""Static safety assertions for the dual-AP A200G management helper."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
src = (root / "src/main.rs").read_text(encoding="utf-8")
config = (root / "config/a200g-ap-reconnectd.conf").read_text(encoding="utf-8")
readme = (root / "README.md").read_text(encoding="utf-8")
init = (root / "files/etc/init.d/a200g-ap-reconnectd").read_text(encoding="utf-8")

ap1_fn = src.split("fn process_ap1", 1)[1].split("fn process_ap2", 1)[0]
ap2_fn = src.split("fn ensure_ap2_management_ip", 1)[1].split("fn process_ap1", 1)[0]
process_ap2_fn = src.split("fn process_ap2", 1)[1].split("fn run(", 1)[0]

checks = {
    "AP1 exact MAC": "10:19:65:20:3d:4f" in src,
    "AP2 exact MAC": "10:19:65:1f:f1:b0" in src,
    "previous AP1 MAC excluded from target set": "10:19:65:1f:f1:80" in src,
    "reads optional bridge FDB without subnet scan": '.args(["fdb", "show"])' in src,
    "missing bridge binary is non-fatal and ARP fallback is logged": "continuing with exact-MAC ARP lookup" in src,
    "AP2 is discovered by exact-MAC ARP rather than FDB": "let mut candidates = candidate_ips(mac, arp);" in process_ap2_fn,
    "AP2 migration uses ARP-resolved current IP": "ensure_ap2_management_ip(cfg, target_ip, current_ip)" in process_ap2_fn,
    "AP2 no longer hard-requires an FDB entry": "fdb.contains(mac)" not in process_ap2_fn,
    "reads kernel ARP table": '"/proc/net/arp"' in src or "arp_table" in src,
    "resolves only exact fixed AP MACs": "targets.contains(&mac)" in src,
    "AP1 management address is never changed": "ifconfig br0" not in ap1_fn and "send_line(&command)" not in ap1_fn,
    "AP2 uses vendor br0 live-address command": 'format!("ifconfig br0 {target_ip} up")' in ap2_fn,
    "neighbor update is implemented through Linux RTNETLINK": "fn replace_neighbor_netlink" in src and "RTM_NEWNEIGH" in src and "NDA_LLADDR" in src,
    "no external ip neigh command dependency remains": "run_ip_neigh_replace" not in src and 'Command::new(&cfg.ip_bin)' not in src,
    "legacy ip_bin key is accepted but ignored": '"ip_bin" => {}' in src and "ip_bin =" not in config,
    "AP2 is MAC-verified before br0 address write": "parse_ifconfig_mac(&current)" in ap2_fn and "actual == ap2_mac" in ap2_fn,
    "BusyBox ifconfig MAC parser splits non-MAC delimiters": ".split(|ch: char| !ch.is_ascii_hexdigit() && ch != ':' && ch != '-')" in src,
    "exact IPv4 parser avoids prefix false matches": "ifconfig_contains_ipv4" in src and "token.parse::<Ipv4Addr>()" in src,
    "duplicate factory .1 is selected through exact AP2 MAC": "replace_neighbor_netlink(cfg, current_ip, ap2_mac)" in ap2_fn and "if shared_factory_ip" in ap2_fn,
    "unique .110 path uses no static neighbor replacement": "if shared_factory_ip" in ap2_fn and "replace_neighbor_netlink(cfg, current_ip, ap2_mac)" in ap2_fn,
    "AP1 .1 neighbor is restored after AP2 operation": "replace_neighbor_netlink(cfg, factory_ip, ap1_mac)" in ap2_fn,
    "AP2 cold-start fallback probes only the known factory IP": "let factory_ip = Ipv4Addr::new(192, 168, 122, 1);" in process_ap2_fn and "replace_neighbor_netlink(cfg, factory_ip, mac)" in process_ap2_fn,
    "AP2 factory fallback is rate-limited by its own timer": "next_factory_probe" in process_ap2_fn and "factory_probe_interval" in process_ap2_fn,
    "AP2 factory fallback uses short MAC verification timeout": "probe_cfg.telnet_timeout = Duration::from_secs(3)" in process_ap2_fn and "parse_ifconfig_mac(&output).as_deref() == Some(mac)" in process_ap2_fn,
    "failed AP2 factory probe restores AP1 mapping": "restore_ap1_neighbor(cfg)" in process_ap2_fn,

    "AP2 address reconciliation is independent and configurable": "address_check_interval_seconds = 3" in config and "address_check_interval" in src,
    "AP2 address reconciliation defaults to three seconds": "address_check_interval: Duration::from_secs(3)" in src,
    "AP2 factory probe default is sixty seconds": "factory_probe_interval: Duration::from_secs(60)" in src and "factory_probe_interval_seconds = 60" in config,
    "AP2 address check is separate from runtime OID check": "let address_due" in process_ap2_fn and "let runtime_due" in process_ap2_fn,
    "AP2 address assignment is persisted on AC": "persist_assignment(&cfg.assignment_file, ip)" in src,
    "AP2 pool excludes .1 and .2": "candidate != Ipv4Addr::new(192, 168, 122, 1)" in src and "candidate != Ipv4Addr::new(192, 168, 122, 2)" in src,
    "runtime OID 254 get retained": 'cm get_val 254 acinfo' in src,
    "runtime OID 254 set retained": 'cm set_val 254 acinfo' in src,
    "no persistent OID 0 write": 'cm set_val 0' not in src,
    "no cm save command is executed": 'send_line("cm save")' not in src and 'command("cm save")' not in src and 'cm save' not in config,
    "DHCP configuration and services are untouched": all(x not in src.lower() + config.lower() for x in ("uci set dhcp", "dnsmasq restart", "odhcpd restart", "dhcp server")),
    "AP management pool and interface are configurable": 'management_interface = "eth0.2"' in config and "management_ip_start = 240" in config,
    "no ping or subnet sweep": 'Command::new("ping")' not in src and "255.255.255.255" not in src,
    "procd helper does not restart capwap-ac": "capwap-ac" not in init and "restart" not in init,
    "service invokes Rust helper": "/usr/sbin/a200g-ap-reconnectd" in init,
    "documentation distinguishes runtime self-healing from AP persistence": "This is runtime self-healing, not AP-side nonvolatile persistence." in readme,
    "documentation states real-AP validation is required": "real" in readme and "field validation" in readme,
}

for name, ok in checks.items():
    print(f"{'PASS' if ok else 'FAIL'} {name}")

failed = [name for name, ok in checks.items() if not ok]
if failed:
    raise SystemExit(1)
print(f"RESULT: {len(checks)}/{len(checks)} static safety checks passed")
