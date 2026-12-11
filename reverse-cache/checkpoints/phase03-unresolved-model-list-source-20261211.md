# H3C AC Reverse Engineering — Phase 03 checkpoint

Date: 2026-12-11
Repository: zhouzhehong/capwap-ac-build
Status: **INCOMPLETE — do not mark checklist item 03 complete**

## Scope

Continue the final unresolved part of checklist item 03:
- identify the source and initialization path for H100 AC context pointer/list at `ctx+0x2CC8`;
- determine how that list is populated;
- trace how its selected string reaches the WTP record at `record+0x68`;
- cross-check the equivalent H200 path;
- only then finalize the semantics of the `strncmp(..., "A200", 4)` branches used by Configure Response assembly.

Do not repeat the already completed Join Request TLV mapping unless the new dataflow requires a targeted re-check.

## Firmware inputs re-opened and verified in this session

The three archived firmware ZIP SHA-256 values match the existing static audit:

| Input | SHA-256 |
|---|---|
| `A200GV100R005.zip` | `29271064dcaaefea8856efe114b4497e8978a133de24779500b861a57cf839ae` |
| `H3C H100V100R016 .zip` | `9fbfb00bd5997de7c1d095da51cf7516c83c5c224c98301c66df7559f89cbdae` |
| `H3C H200V100R006.zip` | `9d46b3fc384506d2aac8c742c8cf061c377556151ada33e75cb8512dcc388afe` |

The extracted firmware images have SquashFS 4.0 little-endian filesystems:
- H100 SquashFS starts at image offset `0x160000`; filesystem `bytes_used=5,455,445`; inode table relative offset `0x52FDAD`; directory table relative offset `0x53197D`.
- H200 SquashFS starts at image offset `0x160000`; filesystem `bytes_used=5,604,413`; inode table relative offset `0x554195`; directory table relative offset `0x555E05`.
- A200G SquashFS starts at image offset `0x150000`; filesystem `bytes_used=1,752,119`; inode table relative offset `0x1A9EE0`; directory table relative offset `0x1AAACD`.

These values were parsed from the 96-byte SquashFS superblocks after ZIP extraction.

## Environment blocker

The current analysis container does not have the previous extracted rootfs/ELF/disassembly paths. In this container:
- `unsquashfs` / `sasquatch` are absent;
- no `/dev/loop*` or `/dev/loop-control` devices exist;
- the running kernel is `6.18.64`, while the visible module tree is for `6.12.107`, so the installed `squashfs.ko.xz` cannot be loaded through `modprobe`;
- attempting to restore `squashfs-tools` through the system package manager timed out.

No claim is made that the original firmware files are damaged. Their ZIP hashes match the known baseline. This is an extraction-tool/runtime limitation only.

## Working notes inherited from the previous analysis — pending revalidation

These points are prior-turn static-analysis notes, not fresh instruction-level confirmation in this checkpoint:

1. H100 Configure Response assembly reads `WTP-record+0x68` and compares its first four bytes with `"A200"`.
2. The `0xFDF7` branch was reported to select configuration data at `record+0xAC` on match and `record+0xA4` otherwise.
3. The `0xFDFA` branch was reported to have an additional `Module_IsSupport_ApRoamingKickEn()` capability gate and a model comparison with the opposite branch direction; this must be rechecked against H100 machine code and then H200.
4. Join processing was reported to use a name/type selection list reachable from `ctx+0x2CC8`; initialization and population of that list have not been proven.
5. A prior analysis separated the Join fields `0x0026` BoardData, `0x0027` Vendor Info, and `0x002D` WTP Host Name. They must not be conflated. The string at `record+0x68` has not yet been proven to be the raw BoardData model string.

The prior session also corrected several false leads: a 36-byte session slot was not the payload buffer for a different `0x01F5` parser path; that path allocates a dynamic payload buffer. A separate parser path handled a 44-byte/11-u32 record. Do not infer an overflow merely by comparing those different structures.

## Required next steps

1. Restore a working read-only SquashFS extraction path, or restore previously extracted H100/H200 rootfs and the exact `/bin/AC` ELF files.
2. Verify extracted `/bin/AC` hashes against the recorded static-audit baselines:
   - H100: `ff302b6fb9b321db1d4038f50f355be39793aed540d870c0880334fe3c010d65`
   - H200: `dcbbb58f68761dd9659301bdfbbe8d0c2879894cb560cdebfb69741c8384a6ca`
3. Reconstruct `ctx+0x2CC8` initialization: enumerate all writes to that offset, trace allocation/constructor and every source getter/config loader, inspect referenced string tables, and resolve relevant relocations/GOT symbols.
4. Follow list selection through the write into `WTP-record+0x68`, recording exact copy length, terminator behavior, and conditions.
5. Cross-check H200 at the same semantic level, not merely by nearby function addresses.
6. Re-evaluate the `0xFDF7` and `0xFDFA` decisions using the now-proven field source.
7. Keep checklist item 03 unchecked until all of the above is complete.

## Change boundary

- No production openCAPWAP source was modified.
- No original AC runtime execution or physical AP test was performed.
- This checkpoint is a work-progress record, not a completion report.
