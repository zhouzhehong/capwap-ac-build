# Firmware and ELF SHA-256 manifest

The source archive checksums were recomputed after materializing the firmware ZIPs on 2026-12-11. Extracted ELF checksums below are reference values carried forward from the earlier static audit and require a fresh extraction/hash pass before being marked reverified.

## Source firmware ZIPs

| Firmware | Size | SHA-256 | Status |
|---|---:|---|---|
| H100 V100R016 | 6,792,125 bytes | `9fbfb00bd5997de7c1d095da51cf7516c83c5c224c98301c66df7559f89cbdae` | Recomputed 2026-12-11 |
| H200 V100R006 | 6,963,364 bytes | `9d46b3fc384506d2aac8c742c8cf061c377556151ada33e75cb8512dcc388afe` | Recomputed 2026-12-11 |
| A200G V100R005 | 3,061,152 bytes | `29271064dcaaefea8856efe114b4497e8978a133de24779500b861a57cf839ae` | Matches prior audit; fresh session hash pending |

## Extracted compiled ELF reference values

| ELF | Size | SHA-256 | Status |
|---|---:|---|---|
| H100 `/bin/AC` | 464,613 bytes | `ff302b6fb9b321db1d4038f50f355be39793aed540d870c0880334fe3c010d65` | Prior static-audit reference |
| H200 `/bin/AC` | 468,709 bytes | `dcbbb58f68761dd9659301bdfbbe8d0c2879894cb560cdebfb69741c8384a6ca` | Prior static-audit reference |
| A200G `/bin/WTP` | 329,527 bytes | `8a436e760d4e58f75ded310bb9470ee6d1e4c72e14f96563203edc045adbc58b` | Prior static-audit reference |

These are metadata records only. The proprietary binaries themselves are not stored in this public repository.
