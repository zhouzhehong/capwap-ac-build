#!/usr/bin/env python3
"""Apply the fixed-hardware-MAC-only A200G peer identity rule.

The preceding compatibility migration temporarily records remote IPv4 in the
peer structure. This final policy patch ensures that no transport metadata is
used to decide whether two Discovery events belong to the same physical AP.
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


old_equal = (
    "    return a->ifindex == b->ifindex && a->vlan_id == b->vlan_id &&\n"
    "           memcmp(a->mac, b->mac, sizeof(a->mac)) == 0 &&\n"
    "           a->remote_ipv4 == b->remote_ipv4;\n"
)
new_equal = "    return memcmp(a->mac, b->mac, sizeof(a->mac)) == 0;\n"
replace("A200GPeerL2.c", old_equal, new_equal, "peer equality uses fixed AP hardware MAC only")

old_test = (
    '    a.local_ipv4 = inet_addr("192.168.122.2");\n'
    '    a.remote_ipv4 = inet_addr("192.168.122.1");\n'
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
    '    b.mac[5] ^= 1U; /* same source IPv4, different AP MAC */\n'
    "    assert(!A200GPeerIdentityEqual(&a, &b));\n"
    "    b = a;\n"
    '    b.remote_ipv4 = inet_addr("192.168.122.245");\n'
    "    assert(!A200GPeerIdentityEqual(&a, &b)); /* same MAC, second logical stack */\n"
)
new_test = (
    '    a.local_ipv4 = inet_addr("192.168.122.2");\n'
    '    a.remote_ipv4 = inet_addr("192.168.122.1");\n'
    "    b = a;\n"
    "    b.packet_sock = 12; /* socket descriptor is transport, not identity */\n"
    '    b.local_ipv4 = inet_addr("192.168.5.4"); /* endpoint may change */\n'
    "    assert(A200GPeerIdentityEqual(&a, &b));\n"
    "    b.vlan_id = 3; /* VLAN is transport metadata, not device identity */\n"
    "    assert(A200GPeerIdentityEqual(&a, &b));\n"
    "    b = a;\n"
    "    b.ifindex++; /* receiving interface is transport metadata */\n"
    "    assert(A200GPeerIdentityEqual(&a, &b));\n"
    "    b = a;\n"
    '    b.mac[5] ^= 1U; /* different hardware MAC means different AP */\n'
    "    assert(!A200GPeerIdentityEqual(&a, &b));\n"
    "    b = a;\n"
    '    b.remote_ipv4 = inet_addr("192.168.122.245"); /* source IP is mutable */\n'
    "    assert(A200GPeerIdentityEqual(&a, &b));\n"
)
replace("tests/test_a200g_peer_l2.c", old_test, new_test, "MAC-only identity regression cases")
replace(
    "tests/test_a200g_peer_l2.c",
    'composite MAC/source-IPv4 identity");',
    'fixed hardware MAC-only AP identity");',
    "peer test summary",
)
replace(
    "tools/check_a200g_integration.py",
    '"peer identity is interface VLAN MAC and source IPv4": ("A200GPeerL2.c", "a->remote_ipv4 == b->remote_ipv4"),',
    '"peer identity is fixed AP MAC only": ("A200GPeerL2.c", "memcmp(a->mac, b->mac, sizeof(a->mac)) == 0"),',
    "static integration audit identity expectation",
)

peer_source = (root / "A200GPeerL2.c").read_text(encoding="utf-8")
if "a->ifindex == b->ifindex" in peer_source:
    raise SystemExit("FAIL: interface index still participates in peer identity")
if "a->vlan_id == b->vlan_id" in peer_source:
    raise SystemExit("FAIL: VLAN still participates in peer identity")
if "a->remote_ipv4 == b->remote_ipv4" in peer_source:
    raise SystemExit("FAIL: remote IPv4 still participates in peer identity")
if new_equal.strip() not in peer_source:
    raise SystemExit("FAIL: fixed AP MAC comparison missing")

ledger = root / "A200G_REPAIR_NOTES.md"
ledger_text = ledger.read_text(encoding="utf-8")
entry = "## 2026-12-14 — Supersede composite key: hardware MAC only"
if entry not in ledger_text:
    ledger.write_text(
        ledger_text
        + """

## 2026-12-14 — Supersede composite key: hardware MAC only

Correction to the earlier same-MAC/multiple-source-IPv4 experiment: remote source IPv4 must not participate in AP session identity. The final key is the six-byte fixed AP hardware MAC only. A new MAC creates an independent session; a new Discovery from an existing MAC replaces only that MAC's old session. A different MAC never evicts it, even with the same IPv4 address and UDP port.

IPv4, UDP port, VLAN, receiving interface, and socket descriptors are transport metadata only. They may be updated for packet delivery but cannot decide whether an AP is new or existing. Echo, Configure, and other non-Discovery messages do not cause replacement.

This final policy supersedes the preceding composite peer-key note. Existing CAPWAP parsing, Configure response and WLAN Type 65009 delivery code are retained.
""",
        encoding="utf-8",
        newline="\n",
    )
    print("PATCHED: append-only correction to repair ledger")
else:
    print("PASS: MAC-only correction already recorded")

doc = root / "docs/A200G_MAC_ONLY_PEER_IDENTITY_20261214.md"
doc.write_text(
    """# A200G fixed hardware MAC-only peer identity — 2026-12-14

This is the final policy and supersedes the earlier composite-key experiment.

The AP's fixed hardware Ethernet MAC is the only device/session identity key:

- New MAC: allocate an independent AP session.
- Existing MAC plus a new Discovery: retire only that MAC's previous session and create its replacement.
- Different MAC: never evict or merge another AP's session, even when IP and UDP port are identical.
- Echo, Configure, and other non-Discovery messages do not trigger replacement.

IPv4 address, UDP source port, VLAN, receiving interface, and socket descriptors are transport metadata. They may change and may be used to send replies, but they are not part of identity.

The existing CAPWAP protocol parsing, Configure/Change-State behavior and WLAN Type 65009 delivery remain intact. Host tests and the MIPS build are required before physical deployment; they do not replace the two-AP field test.
""",
    encoding="utf-8",
    newline="\n",
)
print("PASS: A200G peer identity compares fixed hardware MAC only")
