# Extracted ELF inventory

| Firmware | Extracted path | Size | Format |
|---|---|---:|---|
| H100 V100R016 | `/bin/AC` | 464,613 bytes | ELF32, MIPS32r2, big-endian, O32 |
| H200 V100R006 | `/bin/AC` | 468,709 bytes | ELF32, MIPS32r2, big-endian, O32 |
| A200G V100R005 | `/bin/WTP` | 329,527 bytes | ELF32, MIPS32r2, little-endian, O32 |

H100/H200 AC ELF sizes and architecture, and A200G WTP ELF size and architecture, are from existing static-audit records. SHA-256 reference values are in `firmware-and-elf-manifest.md`.

The H100/H200 AC endianness differs from A200G WTP. Do not copy native in-memory structs across platforms; compare the network serialization and byte order instead.

No extracted ELF binary is stored in this public repository.
