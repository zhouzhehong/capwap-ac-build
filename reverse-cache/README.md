# Reverse-engineering cache

This directory is the durable index for H3C AC/WTP reverse-engineering inputs and generated analysis artifacts.

## Important visibility rule

The parent repository is **public**. The original H3C firmware and extracted vendor executables (`AC`, `WTP`, vendor shared libraries) are proprietary vendor binaries. They are therefore **not copied into this public repository**. Do not place raw vendor firmware, extracted vendor ELF files, or complete vendor disassemblies here.

To persist those binary inputs between analysis environments, create a separate **private GitHub repository** and provide its URL. The current GitHub connector can write files into existing repositories but cannot create a new repository or change this repository's visibility.

## Cache layout

- `manifest/firmware-and-elf.sha256` — verified SHA-256 values and sizes for source firmware archives and extracted primary ELF files.
- `metadata/elf-inventory.md` — architecture, ABI, file size, and provenance notes.
- `checkpoints/` — resumable task checkpoints and progress reports.
- `analysis-index.md` — index of reverse-engineering findings and the next exact work item.
- `tools/` — reproducible extraction, hashing, and metadata scripts (no vendor binary payloads).

## Reproducibility rules

1. Hash every input before extracting it.
2. Hash every extracted ELF after extraction.
3. Record firmware version, rootfs path, ELF path, ELF size, ELF SHA-256, architecture, endianness and ABI.
4. Keep H100 and H200 outputs in separate directories; never overwrite one with the other.
5. Do not call a file “verified” unless its hash matches the recorded value.
6. Record static disassembly conclusions separately from runtime and physical-AP validation.
7. Do not modify production openCAPWAP source during the reverse-engineering phase.
