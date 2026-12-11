# Reverse-cache status — 2026-12-11

## Persisted and read-back verified on GitHub

Repository: zhouzhehong/capwap-ac-build
Cache root: reverse-cache/

- Five existing reverse-engineering / engineering reports copied from the Library into reverse-cache/reports/.
- Phase 02 Join Request findings saved as a continuity checkpoint under reverse-cache/checkpoints/.
- Phase 03 unresolved model-list source checkpoint copied under reverse-cache/checkpoints/; Phase 03 remains incomplete.
- reverse-cache/analysis-index.md created to locate the preserved reports and restart point.
- Firmware ZIP and extracted firmware-image BIN SHA-256 values recorded in reverse-cache/manifest/firmware-and-elf-manifest.md.
- All saved report/checkpoint/index/manifest files were fetched back from GitHub after writing to verify their presence.

## Current-container files found

The following source input files remain available in the current container:
- H100 V100R016 ZIP and extracted firmware image BIN.
- H200 V100R006 ZIP and extracted firmware image BIN.
- A200G V100R005 ZIP and extracted firmware image BIN.
- Existing H100/H200 static audit Markdown.

Their current SHA-256 values are recorded in the manifest. These firmware archives and image BINs have not been uploaded to this public repository in this backup pass.

## Not yet preserved as raw reverse-engineering outputs

A fresh container inventory found no extracted primary executables or raw disassembly outputs:
- H100 /bin/AC
- H200 /bin/AC
- A200G /bin/WTP
- AC_H100_load0_disasm.txt
- WTP_full_disasm.txt
- full dynamic symbol and relocation dumps

The executable ELF hashes listed in the manifest are reference values from the previous static audit, not freshly re-extracted in this session. They remain to be revalidated.

The current environment has llvm-objdump, objdump and readelf, but no unsquashfs/sasquatch, no loop devices, and no SquashFS extraction utility. A prior package-manager installation attempt timed out. The firmware image BINs themselves are present and hash-verified; this is an extraction-tool limitation, not evidence of corrupt firmware.

## Next recovery steps

1. Restore a SquashFS extractor in the analysis environment.
2. Extract H100/H200 AC and A200G WTP; verify the extracted ELF hashes.
3. Generate complete per-firmware disassembly, dynamic symbols, relocations and relevant strings/xrefs.
4. Store those derived text artifacts under reverse-cache/disassembly/, reverse-cache/symbols/, reverse-cache/relocations/, each with SHA-256 and tool/version notes.
5. Resume Phase 03 from ctx+0x2CC8 list initialization and its dataflow to WTP-record+0x68.
6. Do not repeat Phase 02 unless a newly discovered dataflow directly requires targeted rechecking.

No openCAPWAP production source was modified. No original H100/H200 AC runtime execution or new physical AP test was performed.
