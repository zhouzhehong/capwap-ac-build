#!/usr/bin/env python3
"""Static regression guard for A200G dual-AP strict MAC identity repairs."""
from pathlib import Path
import re
import sys
if len(sys.argv) != 2:
    raise SystemExit(f"usage: {Path(sys.argv[0]).name} SOURCE_ROOT")
ROOT = Path(sys.argv[1]).resolve()
def read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8", errors="strict")
def require(ok: bool, label: str) -> None:
    if not ok:
        raise SystemExit(f"FAIL: {label}")
    print(f"PASS: {label}")
peer_h, peer = read("A200GPeerL2.h"), read("A200GPeerL2.c")
config, config_ac = read("ACConfigFile.c"), read("config.ac")
main, network = read("ACMainLoop.c"), read("CWNetwork.c")
gate, rtk = read("A200GRtkPeerGate.c"), read("ACRtkVendor.c")
gate_test = read("tests/test_a200g_rtk_peer_gate.c")
bootstrap_check = read("tests/check_a200g_bootstrap_integration.py")
require("void A200GPeerL2SetRequired(int required);" in peer_h and
        "int A200GPeerL2IsRequired(void);" in peer_h,
        "strict peer mode exposes shared API")
require("__atomic_store_n(&g_a200g_peer_required" in peer and
        "__atomic_load_n(&g_a200g_peer_required" in peer,
        "strict peer mode flag is atomic")
require("gConfigValuesCount = 28;" in config and
        'gConfigValues[27].code = "</A200G_REQUIRE_L2_PEER>";' in config and
        "gConfigValues[27].value.int_value = 1;" in config,
        "dual-AP build defaults to fail-closed MAC identity")
require("A200GPeerL2SetRequired(gConfigValues[27].value.int_value != 0);" in config and
        "</A200G_REQUIRE_L2_PEER> 1" in config_ac,
        "strict peer policy activates before listeners")
require("gConfigValuesCount = 28;" in bootstrap_check and
        "A200G_REQUIRE_L2_PEER" in bootstrap_check,
        "bootstrap integration regression tracks the added strict L2 config field")
retire = re.search(r"static int CWACRetirePeerSession\([^)]*\)\s*\{(?P<body>.*?)\n\}", main, re.S)
require(bool(retire) and "isRequestClose" in retire.group("body") and
        "A200GPeerIdentityClear" not in retire.group("body"),
        "Discovery retire no longer clears worker-owned peer metadata")
close = re.search(r"void _CWCloseThread\(int i\)\s*\{(?P<body>.*?)\n\}", main, re.S)
require(bool(close) and "A200GPeerIdentityClear(&gWTPs[i].peer)" in close.group("body"),
        "WTP teardown worker clears its own peer metadata")
lookup = re.search(r"CWWTPManager \*CWWTPByAddress\([^)]*\)\s*\{(?P<body>.*?)\n\}", main, re.S)
require(bool(lookup) and "A200GPeerL2IsRequired() && (peerPtr == NULL || !peerPtr->valid)" in lookup.group("body"),
        "strict WTP lookup refuses IP/UDP identity fallback")
callback = main.find("A200G strict L2 mode: dropping CAPWAP packet without Ethernet peer MAC metadata")
require(callback >= 0 and "return;" in main[callback:callback + 300],
        "incoming packets without captured MAC are dropped")
send = re.search(r"CWBool CWNetworkSendUnsafeUnconnectedPeer\([^)]*\)\s*\{(?P<body>.*?)\n\}", network, re.S)
require(bool(send) and "if(A200GPeerL2IsRequired())" in send.group("body") and
        "CWNetworkSendUnsafeUnconnected(sock, addrPtr, buf, len)" in send.group("body"),
        "legacy UDP send fallback is available only with strict mode off")
valid = re.search(r"static int key_valid\([^)]*\)\s*\{(?P<body>.*?)\n\}", gate, re.S)
equal = re.search(r"static int key_equal\([^)]*\)\s*\{(?P<body>.*?)\n\}", gate, re.S)
require(bool(valid) and "key->ifindex > 0" not in valid.group("body") and
        "memcmp(key->mac, zero" in valid.group("body"),
        "Type 65009 accepts a valid MAC independent of ifindex")
require(bool(equal) and "memcmp(a->mac, b->mac, 6) == 0" in equal.group("body") and
        "ifindex" not in equal.group("body") and "vlan_id" not in equal.group("body"),
        "Type 65009 accepted-peer registry keys by MAC only")
require("return 1; /* MAC is the key; ifindex/VLAN remain send metadata only. */" in rtk,
        "Type 65009 captures stable MAC and transport metadata separately")
require("VLAN is transport metadata" in gate_test and "ifindex is transport metadata" in gate_test,
        "Type 65009 regression covers VLAN and interface changes")
checker = ROOT / "tools/check_a200g_type129_integration.py"
if checker.is_file():
    body = checker.read_text(encoding="utf-8")
    require("physical AP identity is fixed hardware MAC only" in body and
            "physical AP identity is interface + VLAN + MAC" not in body,
            "Type 129 integration checker agrees with MAC-only identity")
print("PASS: all A200G strict MAC-only safety guards")
