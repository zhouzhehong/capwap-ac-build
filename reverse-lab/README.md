# H3C AC Reverse Engineering Lab

This is an isolated work area on branch `h3c-ac-reverse-lab`. The `main` branch has not been changed.

## Phase 03 target

The workflow runs targeted Ghidra analysis on H100 V100R016 and H200 V100R006 AC executables, focusing on:

- References related to `ctx+0x2CC8`.
- String-table entries and xrefs, especially `A200`, `EI`, product/model and APDB/WTP strings.
- Candidate memory accesses for WTP record `+0x68`, `+0xA4`, and `+0xAC`.
- References to selector values `0xFDF7` and `0xFDFA`.
- Candidate functions and decompiler hit line indexes.

## Firmware handling

This repository is public. Do not commit vendor firmware, extracted root filesystems, AC ELF files, Ghidra project databases, or decompiled source text.

Configure repository Actions secrets:

- `H100_FIRMWARE_URL`: private direct-download URL for the exact H100 image.
- `H200_FIRMWARE_URL`: private direct-download URL for the exact H200 image.

The workflow downloads both images to the ephemeral runner and verifies the known SHA-256 values before extraction. Firmware and ELF files are not included in the uploaded artifact.

## Important: first-run Actions UI limitation

The workflow file currently exists only on `h3c-ac-reverse-lab`. GitHub's manual `workflow_dispatch` UI requires the workflow file to exist on the repository's default branch. Therefore, while `main` remains untouched, the **Run workflow** button will not yet appear in the Actions UI.

To use the UI without moving or modifying application source code, the workflow definition must also be added to the default branch (or the repository's default branch must be changed to `h3c-ac-reverse-lab`). Neither change has been made. GitHub documents this default-branch requirement here: https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow

## Artifact format

After the workflow successfully runs, GitHub displays the downloadable artifact at the bottom of that run's page:

`H3C-Phase03-Evidence-<run number>`

GitHub packages the evidence folder as a ZIP. It contains H100/H200 text indexes, instruction and function addresses, string xrefs, decompiler matching line numbers, ELF header metadata, and logs. It excludes firmware, ELF files, Ghidra databases and decompiled source text because the repository is public. Artifacts expire after 30 days.

## Evidence discipline

Label conclusions **Binary-verified**, **Documentation-supported**, or **Hypothesis**. Do not conflate WTP Board Data, WTP Name, Vendor Specific data, `productSeries`, APDB entries, or the AC-side product-name string without proving the data flow.
