# Cache status — 2026-12-11

## Persisted in this public repository

- Reverse-cache directory structure and handling rules.
- Source firmware archive SHA-256 values.
- Reference sizes, architecture and SHA-256 values for extracted H100 AC, H200 AC and A200G WTP ELF files.
- The Phase 03 checkpoint is stored at `H3C_AC_REVERSE_PHASE03_CHECKPOINT_20261211.md` in the repository root.

## Not uploaded

- H100 `/bin/AC`
- H200 `/bin/AC`
- A200G `/bin/WTP`
- Extracted proprietary H3C shared libraries
- Complete vendor firmware root filesystems
- Full vendor disassembly dumps

Reason: this repository is public. The binaries are vendor firmware artifacts, so the public cache stores their hashes and metadata only.

## Blocker for a persistent binary cache

A private repository is needed for the original compiled vendor binaries and extracted rootfs artifacts. The available GitHub connection in this session has permission to push to existing repositories, but exposes no operation to create a repository or change visibility. Once a private repository exists, its URL can be used to place the binary cache there.

## Next actions

1. Create a private repository dedicated to firmware reverse-engineering cache.
2. Upload the three original firmware ZIPs or, preferably, the extracted primary ELF files plus required dependent libraries.
3. Store each firmware family in separate paths:
   - `inputs/H100-V100R016/`
   - `inputs/H200-V100R006/`
   - `inputs/A200G-V100R005/`
4. Store generated reports and disassembly artifacts under `analysis/`, with hashes and tool versions.
5. Resume Phase 03 from `ctx+0x2CC8` list initialization and its dataflow to `WTP-record+0x68`.

No openCAPWAP production source was changed.
