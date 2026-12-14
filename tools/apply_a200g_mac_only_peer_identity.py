#!/usr/bin/env python3
"""Enforce fixed AP hardware MAC as the sole C-side CAPWAP session identity."""
from pathlib import Path
import re
import sys

if len(sys.argv) != 2:
    raise SystemExit("usage: apply_a200g_mac_only_peer_identity.py SOURCE_ROOT")
root = Path(sys.argv[1]).resolve()


def read(path):
    return (root / path).read_text(encoding="utf-8")


def write(path, value):
    (root / path).write_text(value, encoding="utf-8", newline="\n")


# Normalize all previously generated comparator variants:
# interface/VLAN/MAC, interface/VLAN/MAC/source-IP, or already MAC-only.
peer_path = "A200GPeerL2.c"
peer = read(peer_path)
fn = re.search(
    r"(?P<head>(?:int|CWBool|bool)[ \t\n]+A200GPeerIdentityEqual[ \t\n]*\([^)]*\)[ \t\n]*\{)"
    r"(?P<body>.*?)"
    r"(?P<tail>\n\})",
    peer,
    re.S,
)
if not fn:
    raise SystemExit("FAIL: cannot locate A200GPeerIdentityEqual() in C source")
body = fn.group("body")
mac_return = re.search(
    r"return[ \t\n]+(?:(?:a->ifindex[ \t]*==[ \t]*b->ifindex[ \t]*&&[ \t\n]*)?"
    r"(?:a->vlan_id[ \t]*==[ \t]*b->vlan_id[ \t]*&&[ \t\n]*)?"
    r"memcmp[ \t\n]*\([ \t\n]*a->mac[ \t\n]*,[ \t\n]*b->mac[ \t\n]*,"
    r"[ \t\n]*sizeof[ \t\n]*\([ \t\n]*a->mac[ \t\n]*\)[ \t\n]*\)[ \t\n]*==[ \t\n]*0"
    r"(?:[ \t\n]*&&[ \t\n]*a->remote_ipv4[ \t]*==[ \t]*b->remote_ipv4)?)[ \t\n]*;",
    body,
    re.S,
)
if mac_return:
    body = body[:mac_return.start()] + "return memcmp(a->mac, b->mac, sizeof(a->mac)) == 0;" + body[mac_return.end():]
    peer = peer[:fn.start("body")] + body + peer[fn.end("body"):]
    write(peer_path, peer)
    print("PATCHED: C peer comparator now uses hardware MAC only")
elif re.search(
    r"return[ \t\n]+memcmp[ \t\n]*\([ \t\n]*a->mac[ \t\n]*,[ \t\n]*b->mac"
    r"[ \t\n]*,[ \t\n]*sizeof[ \t\n]*\([ \t\n]*a->mac[ \t\n]*\)[ \t\n]*\)"
    r"[ \t\n]*==[ \t\n]*0[ \t\n]*;",
    body,
    re.S,
):
    print("PASS: C peer comparator already uses hardware MAC only")
else:
    raise SystemExit("FAIL: peer comparator has an unknown form; refusing blind edit")

# Convert interface/VLAN/source-IP negative test cases to positive identity
# cases. A different six-byte hardware MAC remains a negative identity case.
test_path = "tests/test_a200g_peer_l2.c"
test = read(test_path)
for expression in (r"b\.vlan_id[ \t]*=[ \t]*3;", r"b\.ifindex\+\+;", r"b\.remote_ipv4[ \t]*=[^;]+;"):
    test = re.sub(
        r"(" + expression + r"[ \t\r\n]*assert\()!A200GPeerIdentityEqual",
        r"\1A200GPeerIdentityEqual",
        test,
        count=1,
    )
if "b.mac[5] ^= 1U;" in test:
    mac_case = re.search(r"b\.mac\[5\][^;]*;[ \t\r\n]*assert\((.*?)\);", test, re.S)
    if mac_case and "A200GPeerIdentityEqual" in mac_case.group(1) and not mac_case.group(1).lstrip().startswith("!"):
        test = test[:mac_case.start(1)] + "!" + test[mac_case.start(1):mac_case.end(1)]
if "fixed hardware MAC-only AP identity" not in test:
    test = re.sub(
        r'"[^"]*(?:stable L2 identity|composite MAC/source-IPv4 identity)[^"]*"',
        '"fixed hardware MAC-only AP identity"',
        test,
        count=1,
    )
write(test_path, test)
print("PATCHED: peer tests treat endpoint/VLAN/interface as mutable metadata")

# Repoint the old static integration assertion from composite identity to MAC.
check_path = "tools/check_a200g_integration.py"
checker = read(check_path)
checker, count = re.subn(
    r'^([ \t]*)"peer identity is interface VLAN[^"]*":[ \t]*\("A200GPeerL2\.c",[ \t]*"[^"]*"\),',
    r'\1"peer identity is fixed hardware MAC only": ("A200GPeerL2.c", "memcmp(a->mac, b->mac, sizeof(a->mac)) == 0"),',
    checker,
    count=1,
    flags=re.M,
)
if count:
    write(check_path, checker)
    print("PATCHED: integration checker expects MAC-only identity")
elif '"peer identity is fixed hardware MAC only"' in checker:
    print("PASS: integration checker already expects MAC-only identity")
else:
    raise SystemExit("FAIL: cannot locate peer identity check in static integration checker")

# Verify the actual return statement—not merely a comment or test name.
peer = read(peer_path)
fn = re.search(r"A200GPeerIdentityEqual[ \t\n]*\([^)]*\)[ \t\n]*\{(?P<body>.*?)\n\}", peer, re.S)
if not fn:
    raise SystemExit("FAIL: peer identity comparator disappeared after patch")
mac_ret = re.search(
    r"return[ \\t\\n]+([^;]*memcmp\\s*\\([^;]+);",
    fn.group("body"),
    re.S,
)
if not mac_ret or "memcmp(a->mac, b->mac, sizeof(a->mac)) == 0" not in re.sub(r"\\s+", " ", mac_ret.group(1)):
    raise SystemExit("FAIL: final peer identity comparison is not hardware MAC-only")
if any(token in fn.group("body") for token in ("ifindex", "vlan_id", "remote_ipv4", "sin_addr", "source_port")):
    raise SystemExit("FAIL: transport field remains in the peer identity function")

ledger = root / "A200G_REPAIR_NOTES.md"
ledger_text = ledger.read_text(encoding="utf-8")
entry = "## 2026-12-14 — C AC session identity: fixed hardware MAC only"
if entry not in ledger_text:
    ledger.write_text(
        ledger_text
        + """

## 2026-12-14 — C AC session identity: fixed hardware MAC only

The CAPWAP session identity decision is implemented in the C AC, not in the Rust bootstrap helper. The sole identity key is the AP fixed hardware Ethernet MAC. A Discovery from a MAC not present in the session table creates a new independent WTP session. A new Discovery from an already-present MAC retires/replaces only that MAC's prior session. A different MAC never evicts it, even if management IPv4 and UDP port are identical.

Management IPv4, UDP port, VLAN, receiving interface and socket descriptors are transport metadata only. They may be refreshed for packet delivery and Layer-2 reply construction, but they do not participate in session identity. Ordinary Echo, Configure and other non-Discovery messages do not trigger session replacement.

The existing CAPWAP parser, Configure/Change-State flow and WLAN Type 65009 path are retained. This policy supersedes earlier composite-key experiments. No AP persistent configuration or flash state is changed.
""",
        encoding="utf-8",
        newline="\n",
    )
    print("PATCHED: append-only C-side MAC-only identity ledger entry")
else:
    print("PASS: C-side MAC-only identity ledger entry already present")

doc = root / "docs/A200G_MAC_ONLY_PEER_IDENTITY_20261214.md"
doc.write_text(
    """# C AC: fixed hardware MAC-only CAPWAP session identity

The CAPWAP session manager is the C capwap-ac, not the Rust bootstrap helper.

The AP fixed hardware Ethernet MAC is the sole identity key:
- A new MAC creates a new independent WTP session.
- A new Discovery from an existing MAC replaces only that MAC's old session.
- A different MAC never evicts another AP, even if IP address and UDP port are identical.
- Echo, Configure and other non-Discovery packets do not trigger replacement.

IPv4, UDP port, VLAN, receiving interface and socket descriptors are transport metadata. They can be refreshed for sending but cannot decide device identity.

The existing H3C CAPWAP parsing, Configure/Change-State path and WLAN Type 65009 delivery are preserved. Host regression and MIPS build are required before physical deployment; two-AP field testing is still mandatory.
""",
    encoding="utf-8",
    newline="\n",
)
print("PASS: C AC peer identity is fixed hardware MAC only")
