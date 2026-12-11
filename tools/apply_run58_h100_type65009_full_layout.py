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

        /* H100's original AC writes the per-slot driver interface name at
         * slot+0x08 before the SSID field at slot+0x29. */
        {
            char ifname[RTK_SLOT_IFNAME_LEN];
            if(is5g)
                (void)snprintf(ifname, sizeof(ifname), "5G-SSID-%u", slot + 1U);
            else
                (void)snprintf(ifname, sizeof(ifname), "SSID-%u", slot + 1U);
            rtk_store_string(payload, slotBase + RTK_SLOT_IFNAME,
                             RTK_SLOT_IFNAME_LEN, ifname);
        }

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
print("PASS: Run58 Type 65009 H100 wire-layout patch applied")
