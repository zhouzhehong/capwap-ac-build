# Firmware and extracted ELF SHA-256 manifest

All hashes use SHA-256. Source firmware archive hashes and extracted firmware-image hashes were recomputed in the active container on 2026-12-11.

## Original firmware ZIPs

| Firmware archive | Size | SHA-256 | Status |
|---|---:|---|---|
| H100 V100R016 ZIP | 6,792,125 bytes | `9fbfb00bd5997de7c1d095da51cf7516c83c5c224c98301c66df7559f89cbdae` | Recomputed 2026-12-11 |
| H200 V100R006 ZIP | 6,963,364 bytes | `9d46b3fc384506d2aac8c742c8cf061c377556151ada33e75cb8512dcc388afe` | Recomputed 2026-12-11 |
| A200G V100R005 ZIP | 3,061,152 bytes | `29271064dcaaefea8856efe114b4497e8978a133de24779500b861a57cf839ae` | Recomputed 2026-12-11 |

## Extracted firmware image BINs

| Firmware image | Size | SHA-256 | Status |
|---|---:|---|---|
| H100 V100R016 BIN | 6,897,664 bytes | `f10e9ed68388d267d74046d167b05fbd79ade332376e1f85577d2129183bd37b` | Recomputed 2026-12-11; matches prior audit |
| H200 V100R006 BIN | 7,049,216 bytes | `5702de54ce7b380e2bd24e2e8d3e26decd8a795a27545f8b28e74cdf42eabe44` | Recomputed 2026-12-11; matches prior audit |
| A200G V100R005 BIN | 3,129,344 bytes | `a2aba12ba40a4cf63d62857b67637c54ce353412a6b3c503d05eab40151562c2` | Recomputed 2026-12-11 |

## Primary executable ELF reference values

| ELF | Size | SHA-256 | Format | Provenance |
|---|---:|---|---|---|
| H100 `/bin/AC` | 464,613 bytes | `ff302b6fb9b321db1d4038f50f355be39793aed540d870c0880334fe3c010d65` | ELF32 MIPS32r2, big-endian, O32 | Prior static-audit measurement; current session could not re-extract without SquashFS tool |
| H200 `/bin/AC` | 468,709 bytes | `dcbbb58f68761dd9659301bdfbbe8d0c2879894cb560cdebfb69741c8384a6ca` | ELF32 MIPS32r2, big-endian, O32 | Prior static-audit measurement; current session could not re-extract without SquashFS tool |
| A200G `/bin/WTP` | 329,527 bytes | `8a436e760d4e58f75ded310bb9470ee6d1e4c72e14f96563203edc045adbc58b` | ELF32 MIPS32r2, little-endian, O32 | Prior static-audit measurement; current session could not re-extract without SquashFS tool |

The firmware ZIP and BIN files are present in the active analysis container but are not uploaded to this public repository in this backup pass. Extracted executable ELF hashes remain clearly marked as inherited references, not fresh verification.

