#!/usr/bin/env python3
"""Apply the fixed-hardware-MAC-only A200G peer identity rule.

IP address, UDP port, VLAN, interface index and socket descriptors are transport
metadata. They must never decide whether two Discovery events belong to the same
physical AP. The AP hardware MAC is the sole identity key.
"""
from pathlib import Path
import sys

if len(sys.argv) != 2:
    raise SystemExit("usage: apply_a200g_mac_only_peer_identity.py SOURCE_ROOT")

root = Path(sys.argv[1]).resolve()


def replace(path: str, old: str, new: str, label: str) -> None:
    p = root / path
    source = p.read_text(encoding="utf-8")
    if new in source:
        print(f"PASS: {label} already applied")
        return
    if old not in source:
        raise SystemExit(f"FAIL: {label}: source marker mismatch; refusing partial edit")
    p.write_text(source.replace(old, new, 1), encoding="utf-8", newline="\n")
    print(f"PATCHED: {label}")


replace(
    "A200GPeerL2.c",
    "    return a->ifindex == b->ifindex && a->vlan_id == b->vlan_id &&\n"
    "           memcmp(a->mac, b->mac, sizeof(a->mac)) == 0;\n",
    "    return memcmp(a->mac, b->mac, sizeof(a->mac)) == 0;\n",
    "peer equality uses fixed AP hardware MAC only",
)

old_test = (
    '    a.local_ipv4 = inet_addr("192.168.122.2");\n'
    "    b = a;\n"
    "    b.packet_sock = 12; /* socket descriptor is transport, not identity */\n"
    '    b.local_ipv4 = inet_addr("192.168.5.4"); /* local alias is mutable transport state */\n'
    "    assert(A200GPeerIdentityEqual(&a, &b));\n"
    "    b.vlan_id = 3;\n"
    "    assert(!A200GPeerIdentityEqual(&a, &b));\n"
    "    b = a;\n"
    "    b.ifindex++;\n"
    "    assert(!A200GPeerIdentityEqual(&a, &b));\n"
    "    b = a;\n"
    "    b.mac[5] ^= 1U;\n"
    "    assert(!A200GPeerIdentityEqual(&a, &b));\n"
)
new_test = (
    '    a.local_ipv4 = inet_addr("192.168.122.2");\n'
    "    b = a;\n"
    "    b.packet_sock = 12; /* socket descriptor is transport, not identity */\n"
    '    b.local_ipv4 = inet_addr("192.168.5.4"); /* endpoint may change */\n'
    "    assert(A200GPeerIdentityEqual(&a, &b));\n"
    "    b.vlan_id = 3; /* VLAN is transport metadata, not device identity */\n"
    "    assert(A200GPeerIdentityEqual(&a, &b));\n"
    "    b = a;\n"
    "    b.ifindex++; /* ingress interface is transport metadata */\n"
    "    assert(A200GPeerIdentityEqual(&a, &b));\n"
    "    b = a;\n"
    "    b.mac[5] ^= 1U; /* a different hardware MAC is a different AP */\n"
    "    assert(!A200GPeerIdentityEqual(&a, &b));\n"
)
replace("tests/test_a200g_peer_l2.c", old_test, new_test, "MAC-only identity regression cases")
replace(
    "tests/test_a200g_peer_l2.c",
    'stable L2 identity");',
    'fixed hardware MAC-only AP identity");',
    "peer test summary",
)
replace(
    "tools/check_a200g_integration.py",
    '"peer identity is interface VLAN and AP MAC": ("A200GPeerL2.c", "a->ifindex == b->ifindex && a->vlan_id == b->vlan_id"),',
    '"peer identity is fixed AP MAC only": ("A200GPeerL2.c", "memcmp(a->mac, b->mac, sizeof(a->mac)) == 0"),',
    "static integration audit identity expectation",
)

peer_source = (root / "A200GPeerL2.c").read_text(encoding="utf-8")
if "a->ifindex == b->ifindex" in peer_source or "a->vlan_id == b->vlan_id" in peer_source:
    raise SystemExit("FAIL: interface/VLAN still participates in peer identity")
if "memcmp(a->mac, b->mac, sizeof(a->mac)) == 0" not in peer_source:
    raise SystemExit("FAIL: fixed AP MAC comparison missing")

ledger = root / "A200G_REPAIR_NOTES.md"
ledger_text = ledger.read_text(encoding="utf-8")
entry = "## 2026-12-14 — Fixed hardware MAC is the sole AP session identity"
if entry not in ledger_text:
    ledger.write_text(
        ledger_text
        + """

## 2026-12-14 — Fixed hardware MAC is the sole AP session identity

The A200G peer/session identity rule is fixed to the AP's hardware Ethernet MAC only. A new hardware MAC creates an independent AP session. A new Discovery from an already-known hardware MAC replaces only that MAC's previous session. Different MACs never evict one another, even when management IPv4 addresses and UDP ports are identical.

IPv4 address, UDP port, VLAN, receiving interface, and socket descriptor are transport metadata. They may be refreshed for replies but are not identity keys. Ordinary Echo, Configure, and other non-Discovery messages do not trigger session replacement.

The existing CAPWAP packet and WLAN Configure/Type 65009 paths are intentionally left intact. Host peer-identity regression tests and the MIPS build are required before field deployment. No AP persistent configuration or flash state is changed.
""",
        encoding="utf-8",
        newline="\n",
    )
    print("PATCHED: append-only repair ledger entry")
else:
    print("PASS: repair ledger entry already present")

doc = root / "docs/A200G_MAC_ONLY_PEER_IDENTITY_20261214.md"
if not doc.exists():
    doc.write_text(
        """# A200G fixed hardware MAC-only peer identity — 2026-12-14

The AP's fixed hardware Ethernet MAC is the sole device/session identity key.

- New MAC: allocate an independent AP session.
- Existing MAC plus a new Discovery: retire only that MAC's old session and create its replacement.
- Different MAC: never evict or merge another AP's session.
- Ordinary Echo, Configure, and other non-Discovery messages do not trigger replacement.

IPv4 address and UDP source port are mutable transport endpoints. VLAN, receiving interface, and socket descriptors are also transport metadata, not device identity. The Layer-2 send path may use those fields to deliver packets, but the session equality decision compares only the six-byte AP hardware MAC.

The existing CAPWAP protocol, WLAN Configure and Type 65009 payload paths are not redesigned by this identity correction. CI host tests and the MIPS build are not substitutes for a two-AP field test.
""",
        encoding="utf-8",
        newline="\n",
    )
    print("PATCHED: MAC-only identity design note")

print("PASS: A200G peer identity now compares fixed hardware MAC only")
