# H3C AC Reverse Engineering Lab

This is an isolated work area on branch `h3c-ac-reverse-lab`; it does not modify `main`.

## Phase 03 target

The workflow runs targeted Ghidra analysis on H100 V100R016 and H200 V100R006 AC executables, focusing on:

- References related to `ctx+0x2CC8`.
- String-table entries and xrefs, especially `A200`, `EI`, product/model and APDB/WTP strings.
- Candidate memory accesses for WTP record `+0x68`, `+0xA4`, and `+0xAC`.
- References to selector values `0xFDF7` and `0xFDFA`.
- Candidate functions and decompiler line indexes.

## Firmware boundary

This repository is public. Do not commit vendor firmware, extracted root filesystems, AC ELF files, or Ghidra project databases. The workflow downloads firmware from private URLs onto an ephemeral runner and checks both SHA-256 values before extraction.

Configure repository Actions secrets:

- `H100_FIRMWARE_URL`: private direct-download URL for the exact H100 image.
- `H200_FIRMWARE_URL`: private direct-download URL for the exact H200 image.

## Run and download

1. Open **Actions**.
2. Select **H3C AC Phase 03 reverse analysis**.
3. Select branch `h3c-ac-reverse-lab` in **Run workflow**.
4. After completion, open the run and find **Artifacts** at the bottom.
5. Download `H3C-Phase03-Evidence-<run number>`.

The ZIP contains text indexes, function and instruction addresses, string xrefs, decompiler matching line numbers, and logs. It excludes firmware, ELF files, Ghidra databases and decompiled source text because this repository is public. Artifacts expire after 30 days.

## Evidence discipline

Label conclusions **Binary-verified**, **Documentation-supported**, or **Hypothesis**. Do not conflate WTP Board Data, WTP Name, Vendor Specific data, `productSeries`, APDB entries, or the AC-side product-name string without proving the data flow.
