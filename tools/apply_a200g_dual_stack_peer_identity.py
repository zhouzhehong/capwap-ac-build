#!/usr/bin/env python3
"""Apply A200G same-MAC/multiple-source-IPv4 WTP identity repair."""
from pathlib import Path
import sys


def replace(path, old, new, label):
    p = ROOT / path
    s = p.read_text(encoding="utf-8")
    if new in s:
        print(f"PASS: {label} already applied")
        return
    if old not in s:
        raise SystemExit(f"FAIL: {label}: source marker mismatch; no partial edit")
    p.write_text(s.replace(old, new, 1), encoding="utf-8", newline="\\n")
    print(f"PATCHED: {label}")


if len(sys.argv) != 2:
    raise SystemExit("usage: apply_a200g_dual_stack_peer_identity.py SOURCE_ROOT")
ROOT = Path(sys.argv[1]).resolve()

replace("A200GPeerL2.h",
        "    uint32_t local_ipv4;\\n",
        "    uint32_t local_ipv4;\\n"
        "    /* Remote IPv4 separates logical WTP stacks sharing one MAC.\\n"
        "     * UDP source port remains mutable transport state. */\\n"
        "    uint32_t remote_ipv4;\\n",
        "peer identity remote IPv4 field")
replace("A200GPeerL2.c",
        "    return a->ifindex == b->ifindex && a->vlan_id == b->vlan_id &&\\n"
        "           memcmp(a->mac, b->mac, sizeof(a->mac)) == 0;\\n",
        "    return a->ifindex == b->ifindex && a->vlan_id == b->vlan_id &&\\n"
        "           memcmp(a->mac, b->mac, sizeof(a->mac)) == 0 &&\\n"
        "           a->remote_ipv4 == b->remote_ipv4;\\n",
        "peer equality includes remote IPv4")
replace("ACMultiHomedSocket.c",
        "\\t\\t\\t\\tpeer.local_ipv4 = view.destination.sin_addr.s_addr;\\n",
        "\\t\\t\\t\\tpeer.local_ipv4 = view.destination.sin_addr.s_addr;\\n"
        "\\t\\t\\t\\tpeer.remote_ipv4 = view.source.sin_addr.s_addr;\\n",
        "AF_PACKET receive records remote source IPv4")
replace("tests/test_a200g_peer_l2.c",
        "    a.local_ipv4 = inet_addr(\\"192.168.122.2\\");\\n"
        "    b = a;\\n"
        "    b.packet_sock = 12; /* socket descriptor is transport, not identity */\\n"
        "    b.local_ipv4 = inet_addr(\\"192.168.5.4\\"); /* local alias is mutable transport state */\\n"
        "    assert(A200GPeerIdentityEqual(&a, &b));\\n"
        "    b.vlan_id = 3;\\n"
        "    assert(!A200GPeerIdentityEqual(&a, &b));\\n"
        "    b = a;\\n"
        "    b.ifindex++;\\n"
        "    assert(!A200GPeerIdentityEqual(&a, &b));\\n"
        "    b = a;\\n"
        "    b.mac[5] ^= 1U;\\n"
        "    assert(!A200GPeerIdentityEqual(&a, &b));\\n",
        "    a.local_ipv4 = inet_addr(\\"192.168.122.2\\");\\n"
        "    a.remote_ipv4 = inet_addr(\\"192.168.122.1\\");\\n"
        "    b = a;\\n"
        "    b.packet_sock = 12; /* socket descriptor is transport, not identity */\\n"
        "    b.local_ipv4 = inet_addr(\\"192.168.5.4\\"); /* local alias is mutable transport state */\\n"
        "    assert(A200GPeerIdentityEqual(&a, &b));\\n"
        "    b.vlan_id = 3;\\n"
        "    assert(!A200GPeerIdentityEqual(&a, &b));\\n"
        "    b = a;\\n"
        "    b.ifindex++;\\n"
        "    assert(!A200GPeerIdentityEqual(&a, &b));\\n"
        "    b = a;\\n"
        "    b.mac[5] ^= 1U; /* same source IPv4, different AP MAC */\\n"
        "    assert(!A200GPeerIdentityEqual(&a, &b));\\n"
        "    b = a;\\n"
        "    b.remote_ipv4 = inet_addr(\\"192.168.122.245\\");\\n"
        "    assert(!A200GPeerIdentityEqual(&a, &b)); /* same MAC, second logical stack */\\n",
        "unit test covers independent same-MAC source IPv4s")
replace("tests/test_a200g_peer_l2.c",
        "stable L2 identity\\");",
        "composite MAC/source-IPv4 identity\\");",
        "peer test summary")
replace("tools/check_a200g_integration.py",
        '\\"peer identity is interface VLAN and AP MAC\\": (\\"A200GPeerL2.c\\", \\"a->ifindex == b->ifindex && a->vlan_id == b->vlan_id\\"),',
        '\\"peer identity is interface VLAN MAC and source IPv4\\": (\\"A200GPeerL2.c\\", \\"a->remote_ipv4 == b->remote_ipv4\\"),',
        "static audit identity expectation")

ledger = ROOT / "A200G_REPAIR_NOTES.md"
ledger_text = ledger.read_text(encoding="utf-8")
entry = "## 2026-12-14 — Separate logical WTP origins sharing one MAC"
if entry not in ledger_text:
    ledger.write_text(ledger_text + """

## 2026-12-14 — Separate logical WTP origins sharing one MAC

The AP2 read-only audit found only .245/24 in its Linux interface table and one CAPWAP UDP socket from .245:44280 to AC .2:5246. The same AP2 Ethernet MAC was nevertheless observed emitting ARP/CAPWAP traffic from both .1 and .245. This supports two logical packet origins sharing one MAC; it does not prove a second SoC or identify the internal implementation.

The old AC peer key (ifindex, VLAN, Ethernet MAC) was used by both Discovery retirement and WTP lookup, so AP2's two origins could retire or refresh one another. The key now adds captured remote source IPv4: (ifindex, VLAN, Ethernet MAC, remote source IPv4). MAC still separates the two physical APs sharing .1. UDP source port remains mutable transport state and is deliberately not identity.

Host ASan/UBSan tests cover same-MAC/different-source-IP separation, same-source-IP/different-MAC separation, and mutable socket/local-alias handling. MIPS CI and live dual-AP validation remain required. This does not create AP1's absent CAPWAP socket, identify AP2's internal .1 origin, or implement a successful H3C Type 129 response. No AP configuration or flash state is changed.
""", encoding="utf-8", newline="\\n")
else:
    print("PASS: repair ledger entry already present")

doc = ROOT / "docs/A200G_DUAL_STACK_PEER_IDENTITY_20261214.md"
if not doc.exists():
    doc.write_text("""# A200G same-MAC dual-stack peer identity — 2026-12-14

The AP2 audit found .245/24 in its Linux stack and one CAPWAP UDP socket from .245:44280 to AC .2:5246, while the same AP2 MAC emitted traffic from .1 and .245. Two logical packet origins sharing one Ethernet MAC are supported by the evidence; the exact internal hardware/firmware implementation is not yet proven.

AC now identifies a logical WTP by (ifindex, VLAN ID, Ethernet MAC, remote source IPv4). MAC remains essential to distinguish the physical APs when both use .1; source IPv4 separates multiple logical origins behind one MAC. UDP source port is not identity and remains mutable transport state.

Host tests cover the two separation cases and mutable socket/local-alias behavior. MIPS CI and live dual-AP verification remain pending. AP1's absent CAPWAP socket and successful H3C Type 129 response are separate unresolved issues. No AP configuration or flash state is changed.
""", encoding="utf-8", newline="\\n")

if "peer.remote_ipv4 = view.source.sin_addr.s_addr;" not in (ROOT / "ACMultiHomedSocket.c").read_text():
    raise SystemExit("FAIL: ingress source IPv4 is not recorded")
print("PASS: dual-stack peer identity migration complete")
