#!/usr/bin/env python3
"""Apply idempotent A200G strict MAC-only peer safety repairs."""
from pathlib import Path
import sys

def edit(root: Path, filename: str, old: str, new: str, label: str) -> None:
    path = root / filename
    text = path.read_text(encoding="utf-8")
    if new in text:
        print(f"PASS: {label} already applied")
        return
    count = text.count(old)
    if count != 1:
        raise SystemExit(f"FAIL: {label}: expected one anchor in {filename}, found {count}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8", newline="\n")
    print(f"PATCHED: {label}")

def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {Path(sys.argv[0]).name} SOURCE_ROOT")
    root = Path(sys.argv[1]).resolve()
    required = ["ACMainLoop.c", "ACConfigFile.c", "CWNetwork.c", "A200GPeerL2.c",
        "A200GPeerL2.h", "A200GRtkPeerGate.c", "A200GRtkPeerGate.h",
        "ACRtkVendor.c", "config.ac", "tests/test_a200g_rtk_peer_gate.c",
                "tests/check_a200g_bootstrap_integration.py"]
    missing = [name for name in required if not (root / name).is_file()]
    if missing:
        raise SystemExit("FAIL: missing source files: " + ", ".join(missing))

    edit(root, "A200GPeerL2.h",
        "void A200GPeerIdentityClear(A200GPeerIdentity *peer);\n",
        "void A200GPeerIdentityClear(A200GPeerIdentity *peer);\n"
        "/* Require captured Ethernet source-MAC metadata for every CAPWAP peer. */\n"
        "void A200GPeerL2SetRequired(int required);\n"
        "int A200GPeerL2IsRequired(void);\n", "strict peer-mode API")

    edit(root, "A200GPeerL2.c",
        "#include <unistd.h>\n\nstatic uint16_t a200g_checksum",
        "#include <unistd.h>\n\nstatic int g_a200g_peer_required;\n\n"
        "void A200GPeerL2SetRequired(int required)\n{\n"
        "    __atomic_store_n(&g_a200g_peer_required, required ? 1 : 0, __ATOMIC_RELEASE);\n}\n\n"
        "int A200GPeerL2IsRequired(void)\n{\n"
        "    return __atomic_load_n(&g_a200g_peer_required, __ATOMIC_ACQUIRE);\n"
        "}\n\nstatic uint16_t a200g_checksum", "strict peer-mode atomic state")

    edit(root, "ACConfigFile.c", "\tgConfigValuesCount = 27;",
        "\tgConfigValuesCount = 28;", "config value count")

    edit(root, "ACConfigFile.c",
        "\tgConfigValues[26].value.str_value = NULL;\n\n\treturn CW_TRUE;",
        "\tgConfigValues[26].value.str_value = NULL;\n\n"
        "\t/* Strict MAC-only CAPWAP demultiplexing; fail-closed by default. */\n"
        "\tgConfigValues[27].type = CW_INTEGER;\n"
        "\tgConfigValues[27].code = \"</A200G_REQUIRE_L2_PEER>\";\n"
        "\tgConfigValues[27].value.int_value = 1; /* fail closed by default in the A200G dual-AP build */\n\n\treturn CW_TRUE;",
        "strict L2 config parser with fail-closed default")

    edit(root, "ACConfigFile.c",
        "\t/* Configure the separate H3C Mini AP DHCP service before the AF_PACKET\n",
        "\t/* Apply the CAPWAP peer policy before listeners or worker threads start. */\n"
        "\tA200GPeerL2SetRequired(gConfigValues[27].value.int_value != 0);\n\t\n"
        "\t/* Configure the separate H3C Mini AP DHCP service before the AF_PACKET\n",
        "strict L2 config activation")

    edit(root, "config.ac",
        "# H3C Mini AP DHCP bootstrap (special UDP client/server ports 10088/10087).\n",
        "# Same-IP dual-AP safety: refuse CAPWAP packets without AF_PACKET source-MAC metadata.\n"
        "</A200G_REQUIRE_L2_PEER> 1\n\n"
        "# H3C Mini AP DHCP bootstrap (special UDP client/server ports 10088/10087).\n",
        "dual-AP strict mode enabled in shipped config")

    edit(root, "ACMainLoop.c",
        "            /* Detach before waking the old worker: an immediately following\n"
        "             * Join must never resolve back to this Run/closing session. */\n"
        "            A200GPeerIdentityClear(&gWTPs[i].peer);\n"
        "            __atomic_store_n(&gWTPs[i].isRequestClose, CW_TRUE, __ATOMIC_RELEASE);",
        "            /* Exclude this slot from new demux before waking the worker.\n"
        "             * Do NOT clear peer here: the old worker may still be sending.\n"
        "             * Its own _CWCloseThread teardown clears the peer under this mutex. */\n"
        "            __atomic_store_n(&gWTPs[i].isRequestClose, CW_TRUE, __ATOMIC_RELEASE);",
        "discovery retirement peer-clear race")

    edit(root, "ACMainLoop.c",
        "\tif(addressPtr == NULL) return NULL;\n\tCWThreadMutexLock(&gWTPsMutex);",
        "\tif(addressPtr == NULL) return NULL;\n"
        "\tif(A200GPeerL2IsRequired() && (peerPtr == NULL || !peerPtr->valid)) {\n"
        "\t\treturn NULL; /* no IP/UDP tuple identity in strict dual-AP mode */\n"
        "\t}\n"
        "\tCWThreadMutexLock(&gWTPsMutex);",
        "strict WTP lookup no-IP-fallback guard")

    edit(root, "ACMainLoop.c",
        "\t/* Discovery always outranks peer-session lookup. A stable MAC identity can\n"
        "\t * outlive a WTP reboot; never deliver a fresh Discovery to an old Run state. */\n"
        "\tif (dataFlag == CW_FALSE && A200GPeerL2IsDiscoveryRequest(buf, (size_t)readBytes)) {",
        "\t/* Strict dual-AP mode drops the ordinary UDP compatibility path: without\n"
        "\t * AF_PACKET source-MAC metadata two devices sharing an IPv4 tuple cannot\n"
        "\t * be distinguished safely. */\n"
        "\tif(A200GPeerL2IsRequired() && (peerPtr == NULL || !peerPtr->valid)) {\n"
        "\t\tstatic int warnedMissingPeer = 0;\n"
        "\t\tif(!__atomic_exchange_n(&warnedMissingPeer, 1, __ATOMIC_RELAXED))\n"
        "\t\t\tCWLog(\"A200G strict L2 mode: dropping CAPWAP packet without Ethernet peer MAC metadata\");\n"
        "\t\treturn;\n"
        "\t}\n"
        "\t/* Discovery always outranks peer-session lookup. A stable MAC identity can\n"
        "\t * outlive a WTP reboot; never deliver a fresh Discovery to an old Run state. */\n"
        "\tif (dataFlag == CW_FALSE && A200GPeerL2IsDiscoveryRequest(buf, (size_t)readBytes)) {",
        "strict incoming packet fail-closed guard")

    edit(root, "CWNetwork.c",
        "    if(peerPtr == NULL || !peerPtr->valid)\n"
        "        return CWNetworkSendUnsafeUnconnected(sock, addrPtr, buf, len);",
        "    if(peerPtr == NULL || !peerPtr->valid) {\n"
        "        if(A200GPeerL2IsRequired())\n"
        "            return CWErrorRaise(CW_ERROR_SENDING, \"A200G strict L2 mode refuses IP/UDP fallback without peer MAC\");\n"
        "        return CWNetworkSendUnsafeUnconnected(sock, addrPtr, buf, len);\n"
        "    }", "strict send no-IP-fallback guard")

    edit(root, "A200GRtkPeerGate.c",
        "    if(key->has_mac)\n"
        "        return key->ifindex > 0 && (key->mac[0] & 1U) == 0U &&\n"
        "               memcmp(key->mac, zero, sizeof(zero)) != 0;",
        "    if(key->has_mac)\n"
        "        return (key->mac[0] & 1U) == 0U &&\n"
        "               memcmp(key->mac, zero, sizeof(zero)) != 0;",
        "Type 65009 MAC-key validation")

    edit(root, "A200GRtkPeerGate.c",
        "        return a->has_mac && b->has_mac && a->ifindex == b->ifindex &&\n"
        "               a->vlan_id == b->vlan_id && memcmp(a->mac, b->mac, 6) == 0;",
        "        return a->has_mac && b->has_mac && memcmp(a->mac, b->mac, 6) == 0;",
        "Type 65009 MAC-only equality")

    edit(root, "ACRtkVendor.c",
        "        memcpy(key->mac, gWTPs[wtpIndex].peer.mac, sizeof(key->mac));\n"
        "        return key->ifindex > 0;",
        "        memcpy(key->mac, gWTPs[wtpIndex].peer.mac, sizeof(key->mac));\n"
        "        return 1; /* MAC is the key; ifindex/VLAN remain send metadata only. */\n",
        "Type 65009 key extraction")

    edit(root, "tests/test_a200g_rtk_peer_gate.c",
        "    A200GRtkPeerKey ap1, ap2, ap1_other_vlan;",
        "    A200GRtkPeerKey ap1, ap2, ap1_other_vlan, ap1_other_ifindex;",
        "Type 65009 test key setup")

    edit(root, "tests/test_a200g_rtk_peer_gate.c",
        "    ap1_other_vlan = ap1;\n    ap1_other_vlan.vlan_id = 3;\n",
        "    ap1_other_vlan = ap1;\n    ap1_other_vlan.vlan_id = 3;\n"
        "    ap1_other_ifindex = ap1;\n    ap1_other_ifindex.ifindex = 99;\n",
        "Type 65009 metadata-variation fixtures")

    edit(root, "tests/test_a200g_rtk_peer_gate.c",
        "    /* Two APs sharing one IPv4 address must retain independent Type 65009\n"
        "       acknowledgement state. Identity is (ifindex, VLAN, source MAC). */",
        "    /* Two APs sharing one IPv4 address must retain independent Type 65009\n"
        "       acknowledgement state. Identity is the fixed hardware MAC only. */",
        "Type 65009 test contract comment")

    edit(root, "tests/test_a200g_rtk_peer_gate.c",
        "    assert(!A200GRtkPeerGateHasKey(&ap1_other_vlan));\n"
        "    assert(A200GRtkPeerGateMarkKey(&ap1_other_vlan));",
        "    assert(A200GRtkPeerGateHasKey(&ap1_other_vlan)); /* VLAN is transport metadata */\n"
        "    assert(A200GRtkPeerGateMarkKey(&ap1_other_vlan));\n"
        "    assert(A200GRtkPeerGateHasKey(&ap1_other_ifindex)); /* ifindex is transport metadata */\n"
        "    assert(A200GRtkPeerGateMarkKey(&ap1_other_ifindex));",
        "Type 65009 metadata-independent assertions")

    edit(root, "tests/test_a200g_rtk_peer_gate.c",
        "    for(i = 2U + 3U; i < A200G_RTK_PEER_GATE_CAPACITY; ++i) {",
        "    for(i = 2U + 2U; i < A200G_RTK_PEER_GATE_CAPACITY; ++i) {",
        "Type 65009 capacity count correction")

    edit(root, "tests/test_a200g_rtk_peer_gate.c",
        '    puts("PASS: Type 65009 per-MAC/VLAN peer gate, legacy IPv4 fallback, capacity fail-closed");',
        '    puts("PASS: Type 65009 MAC-only peer gate, legacy IPv4 fallback, capacity fail-closed");',
        "Type 65009 test label")

    edit(root, "tests/check_a200g_bootstrap_integration.py",
         'check("gConfigValuesCount = 27;" in config, "config parser count must include five bootstrap fields and seven Mini AP DHCP fields")',
         """check("gConfigValuesCount = 28;" in config and "A200G_REQUIRE_L2_PEER" in config, "config parser count includes bootstrap, Mini AP DHCP, and strict L2 peer flag")""",
         "bootstrap integration count includes strict L2 setting")

    edit(root, "tools/check_a200g_type129_integration.py",
        'require("a->ifindex == b->ifindex" in body and "a->vlan_id == b->vlan_id" in body and "memcmp(a->mac, b->mac" in body,\n        "physical AP identity is interface + VLAN + MAC")',
        'require("memcmp(a->mac, b->mac" in body and "a->ifindex == b->ifindex" not in body and "a->vlan_id == b->vlan_id" not in body,\n        "physical AP identity is fixed hardware MAC only")',
        "Type 129 checker aligns identity contract with fixed MAC behavior")

    edit(root, "tests/test_a200g_peer_l2.c",
        'puts("PASS: Discovery pre-demux detection, AF_PACKET IPv4/UDP checksums, fragment guards, stable interface/VLAN/MAC identity with mutable IPv4/UDP endpoint");',
        'puts("PASS: Discovery pre-demux detection, AF_PACKET IPv4/UDP checksums, fragment guards, fixed MAC identity with mutable transport metadata");',
        "peer L2 test label")

    print("PASS: A200G strict MAC-only session safety fixes applied")

if __name__ == "__main__":
    main()
