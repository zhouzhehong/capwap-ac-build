#!/usr/bin/env python3
"""Apply the audited H100-to-A200G Type 65009 wire-layout correction to Run58."""
from pathlib import Path
import sys

if len(sys.argv) != 2:
    raise SystemExit("usage: apply_run58_h100_type65009_full_layout.py <Run58 source root>")
root = Path(sys.argv[1])

def edit(rel, pairs):
    path = root / rel
    text = path.read_text()
    for old, new in pairs:
        count = text.count(old)
        if count != 1:
            raise SystemExit(f"{rel}: expected exactly one match ({count}) for {old[:80]!r}")
        text = text.replace(old, new, 1)
    path.write_text(text)

edit("ACRtkVendor.c", [
("""#define RTK_RADIO_CHANNEL     0x014U
/*
 * A200G radio+0x18 semantics are not proven. H100 uses its corresponding template word for keepalive.
 * Do not transfer that model-specific meaning to A200G; preserve wire value zero.
 */
#define RTK_RADIO_WORD_18_UNVERIFIED 0x018U
""",
"""#define RTK_RADIO_CHANNEL     0x014U
#define RTK_RADIO_FIX_RATE    0x018U /* A200G WTP applies this via CFG_SetWtpFixRate. */
"""),
("""#define RTK_SLOT_PSK_FORMAT   0x0B0U
#define RTK_SLOT_PASSWORD     0x0B8U
""",
"""#define RTK_SLOT_PSK_FORMAT   0x0B0U
#define RTK_SLOT_PSK_AUX      0x0B4U
#define RTK_SLOT_PASSWORD     0x0B8U
"""),
("c->key_type = 3;       /* legacy slot-0 default: WPA2-PSK */",
 "c->key_type = 3;       /* legacy config enum; serialized as A200G PSK wire type 4 */"),
("""            if(parsed != 0 && parsed != 2 && parsed != 3 && parsed != 4)
                c->invalid = 1;
""",
"""            if(parsed != 0 && parsed != 3 && parsed != 4)
                c->invalid = 1;
"""),
("""    if(slot->key_type != 0 && slot->key_type != 2 &&
       slot->key_type != 3 && slot->key_type != 4)
        return CWErrorRaise(CW_ERROR_INVALID_FORMAT, "RTK: unsupported key_type in WLAN slot");
""",
"""    if(slot->key_type != 0 && slot->key_type != 3 && slot->key_type != 4)
        return CWErrorRaise(CW_ERROR_INVALID_FORMAT,
            "RTK: A200G Type 65009 supports open=0 or PSK=4; legacy WPA2 config value 3 is translated to wire 4");
"""),
("unsigned int radioParam = is5g ? 28U : 11U;",
 "unsigned int radioParam = is5g ? 0x28U : 0x0BU;"),
("rtk_store_u32be(payload, radioBase + RTK_RADIO_WORD_18_UNVERIFIED, 0U);",
 "rtk_store_u32be(payload, radioBase + RTK_RADIO_FIX_RATE, 0U);"),
("""        rtk_store_u32be(payload, slotBase + RTK_SLOT_ENABLE,
                        entry->enable ? 1U : 0U);
        if(!entry->enable) continue;

        rtk_store_string(payload, slotBase + RTK_SLOT_SSID, 33U, entry->ssid);
""",
"""        rtk_store_u32be(payload, slotBase + RTK_SLOT_ENABLE,
                        entry->enable ? 1U : 0U);

        /* The original A200G parser validates this interface name for every
         * slot, including disabled slots. H100 generates the same names. */
        {
            char ifname[RTK_SLOT_IFNAME_LEN];
            if(is5g)
                (void)snprintf(ifname, sizeof(ifname), "5G-SSID-%u", slot + 1U);
            else
                (void)snprintf(ifname, sizeof(ifname), "SSID-%u", slot + 1U);
            rtk_store_string(payload, slotBase + RTK_SLOT_IFNAME,
                             RTK_SLOT_IFNAME_LEN, ifname);
        }
        if(!entry->enable) continue;

        rtk_store_string(payload, slotBase + RTK_SLOT_SSID, 33U, entry->ssid);
"""),
("""        rtk_store_u32be(payload, slotBase + RTK_SLOT_KEY_TYPE,
                        (unsigned int)entry->key_type);
        rtk_store_u32be(payload, slotBase + RTK_SLOT_PSK_FORMAT,
                        (unsigned int)entry->psk_format);
""",
"""        /* Legacy config key_type=3 maps to the A200G PSK wire type 4. */
        {
            unsigned int wireKeyType = entry->key_type == 3 ? 4U :
                                       (unsigned int)entry->key_type;
            rtk_store_u32be(payload, slotBase + RTK_SLOT_KEY_TYPE, wireKeyType);
        }
        rtk_store_u32be(payload, slotBase + RTK_SLOT_PSK_FORMAT,
                        (unsigned int)entry->psk_format);
        rtk_store_u32be(payload, slotBase + RTK_SLOT_PSK_AUX, 0U);
""")
])
edit("ACRtkVendor.c", [
("""#define RTK_SLOT_ENABLE       0x004U
#define RTK_SLOT_SSID         0x029U
""",
"""#define RTK_SLOT_ENABLE       0x004U
#define RTK_SLOT_IFNAME       0x008U
#define RTK_SLOT_IFNAME_LEN   33U
#define RTK_SLOT_SSID         0x029U
""")
])

edit("ACRtkVendor.h", [
("int key_type;       /* AP runtime enum: 0=open, 2=WPA, 3=WPA2, 4=mixed */",
 "int key_type;       /* config: 0=open, 3=legacy WPA2-PSK alias, 4=AP PSK wire enum */")
])
edit("tools/check_a200g_rtk_batch_layout.py", [
("""assert "RTK_RADIO_WORD_18_UNVERIFIED" in source
assert "RTK_RADIO_FORCE_SEC" not in source
assert "radioBase + RTK_RADIO_WORD_18_UNVERIFIED, 0U" in source
assert "H100 uses its corresponding template word for keepalive" in source
""",
"""assert "RTK_RADIO_FIX_RATE" in source
assert "radioBase + RTK_RADIO_FIX_RATE, 0U" in source
assert "RTK_RADIO_FORCE_SEC" not in source
assert "radioParam = is5g ? 0x28U : 0x0BU" in source
"""),
("""    "RTK_SLOT_ENABLE": 0x004,
    "RTK_SLOT_SSID": 0x029,
""",
"""    "RTK_SLOT_ENABLE": 0x004,
    "RTK_SLOT_IFNAME": 0x008,
    "RTK_SLOT_SSID": 0x029,
"""),
("""    "RTK_SLOT_PSK_FORMAT": 0x0B0,
    "RTK_SLOT_PASSWORD": 0x0B8,
""",
"""    "RTK_SLOT_PSK_FORMAT": 0x0B0,
    "RTK_SLOT_PSK_AUX": 0x0B4,
    "RTK_SLOT_PASSWORD": 0x0B8,
"""),
("""assert 0x29 + 33 <= slot_stride
assert 0xB8 + 65 <= slot_stride
assert "rtk_store_u32be" in source
""",
"""assert 0x008 + 33 == 0x029
assert 0x29 + 33 <= slot_stride
assert 0xB8 + 65 <= slot_stride
assert 'snprintf(ifname, sizeof(ifname), "5G-SSID-%u", slot + 1U)' in source
assert 'snprintf(ifname, sizeof(ifname), "SSID-%u", slot + 1U)' in source
assert source.index("RTK_SLOT_IFNAME_LEN, ifname") < source.index("if(!entry->enable) continue;")
assert "entry->key_type == 3 ? 4U" in source
assert "RTK_SLOT_PSK_AUX, 0U" in source
assert "rtk_store_u32be" in source
"""),
("""print("PASS: SSID/security/password offsets match the A200G WTP apply path")
""",
"""print("PASS: all 16 H100-compatible interface names, PSK wire type 4, radio mode 0x28 and fixed-rate field match the WTP parser/apply layout")
""")
])
edit("docs/rtk.conf.example", [
("# For WPA/WPA2 WLAN: key_type=2/3/4, psk_format=1/2/3, password 8..63 bytes",
 "# For WPA2-PSK: key_type=3 (legacy alias; AC serializes AP wire type 4) or 4,\\n# psk_format=1/2/3, password 8..63 bytes. Unsupported key_type=2 is rejected.")
])

edit("docs/A200G_H100_FDF1_PACKET_AUDIT_20261210.md", [
("""A200G receiver: two radio blocks, stride 0xA44; eight slots per radio from +0x20, slot stride 0x144; total payload 0x1488. Slot offsets: enable +0x04, SSID +0x29, isolate +0x4C, broadcast +0x50, station count +0x54, key type +0x5C, PSK format +0xB0, password +0xB8, charset +0xFC. AP inverts broadcast before its setter; Run56 wire inversion matches.
""",
"""A200G receiver: two radio blocks, stride 0xA44; eight slots per radio from +0x20, slot stride 0x144; total payload 0x1488. Radio header: Wi-Fi enable +0x00, power +0x08, radio mode +0x0C, bandwidth +0x10, channel +0x14, fixed rate +0x18. Slot offsets: enable +0x04, mandatory interface name +0x08 (33 bytes, including disabled slots), SSID +0x29, isolate +0x4C, broadcast +0x50, station-count parameter +0x54, encryption type +0x5C, PSK format +0xB0, PSK auxiliary word +0xB4, password +0xB8, charset +0xFC. AP inverts broadcast before its setter; Run56 wire inversion matches.
"""),
("""A200G radio+0x18 is not proven FORCE_SEC. H100 uses its corresponding template word for keepalive, which is not portable proof. Source now calls it RTK_RADIO_WORD_18_UNVERIFIED and preserves zero.
""",
"""A200G WTP applies radio+0x18 through CFG_SetWtpFixRate / CFG_SetWtpFixRate5G; it is fixed rate, not FORCE_SEC or keepalive. The source names it RTK_RADIO_FIX_RATE and emits zero by default. H100's radio-mode conversion includes 2.4 GHz 0x0B and 5 GHz 0x28 (40 decimal), not decimal 28.

The A200G parser at 0x439E48 validates the SSID- / 5G-SSID- interface-name prefix for every slot before continuing. It enters the PSK password branch only for wire encryption type 4 (WEP type 1 uses a separate key path). H100 transTypeEncrypt at 0x453C74 maps the observed WPA2/PSK template pair to wire value 4. Existing AC config key_type=3 is retained only as a legacy input alias and is serialized as wire 4; unsupported value 2 is rejected. The slot+0xB4 auxiliary PSK word is explicitly zero pending live template verification.
""")
])

edit("docs/A200G_INTEGRATION_STATUS.md", [
("The \x60key_type=3\x60 / \x60psk_format=2\x60 combination is the reverse-engineered WPA2/AES mapping; the latter defaults to 2 when omitted from \x60rtk.conf\x60.",
 "Legacy config key_type=3 / psk_format=2 is accepted for compatibility, but the AC serializes A200G's required PSK wire encryption type 4; the cipher selector defaults to 2 when omitted. The WTP parser's PSK password branch is selected only by wire type 4.")
])

ledger = root / "A200G_REPAIR_NOTES.md"
ledger_text = ledger.read_text()
if "Type 65009 H100/A200G wire-field correction" not in ledger_text:
    ledger.write_text(ledger_text + """
## 2026-12-11 — Type 65009 H100/A200G wire-field correction (supersedes prior key_type note)

The earlier note describing key_type=3 as the WPA2/AES wire value was imprecise. key_type=3 is retained only as a legacy rtk.conf input alias. The A200G V100R005 WTP parser at 0x439E48 enters the PSK password branch only when the serialized slot field at +0x5C is wire value 4; H100 transTypeEncrypt at 0x453C74 maps the observed WPA2/PSK template pair (2,2) to 4. The AC translates legacy config 3 to wire 4 and rejects unsupported config value 2.

The parser validates the per-slot driver interface name at slot +0x08 for all eight slots on both radios, including disabled slots. The AC emits SSID-1..SSID-8 and 5G-SSID-1..5G-SSID-8 before the disabled-slot early return. Radio header +0x18 is the fixed-rate value consumed by CFG_SetWtpFixRate / CFG_SetWtpFixRate5G, not FORCE_SEC or keepalive. H100's radio-mode conversion includes 2.4 GHz 0x0B and 5 GHz 0x28 (40 decimal); the prior source's decimal 28 was corrected.

The Type 65009 body remains a complete 0x1488-byte snapshot. rtk_enable=0 and rtk_slot_layout_complete=0 remain unchanged. No physical AP was contacted, and no OID 0 or cm save was issued. These are static reverse-engineering/source corrections; Linux/QEMU parser acceptance and physical AP application are separate validation gates.
""")

print("PASS: Run58 Type 65009 H100 wire-layout patch applied")
