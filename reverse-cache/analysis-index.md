# Reverse-engineering analysis index

Project: H3C H100/H200 AC compatibility with A200G WTP
Repository: zhouzhehong/capwap-ac-build
Cache root: reverse-cache/
Last inventory date: 2026-12-11

## Saved reports

| Path | Contents | Evidence class |
|---|---|---|
| reports/H3C_H100_H200_CAPWAP_static_audit_zh-CN.md | H100/H200 static firmware audit, CAPWAP message flow, parser and Configure-State findings | Existing audit report copied from Library |
| reports/A200G_V100R005_CAPWAP_audit_zh-CN.md | A200G WTP CAPWAP audit, Join/Discovery/Configure findings | Existing audit report copied from Library |
| reports/H100_AC_RunState_137_139_141_reverse_engineering.md | H100 Run-State message 137/139/141 analysis and validation caveats | Existing audit report copied from Library |
| reports/A200G_RUNSTATE_WLAN_INTEGRATION_20261208.md | A200G Run-State and WLAN integration reverse-engineering basis, including Type 65009 | Existing engineering report copied from Library |
| reports/A200G_AUTO_DISCOVERY.md | A200G discovery source and H100 AC comparison | Existing engineering report copied from Library |

## Saved checkpoints

- checkpoints/phase02-join-request-static-result-20261211.md: reconstructed record of the completed Phase 02 Join Request static analysis from the preceding conversation. This is a continuity note, not the original full disassembly listing.
- checkpoints/phase03-unresolved-model-list-source-20261211.md: copied Phase 03 checkpoint. Item 03 remains incomplete; next target is initialization of ctx+0x2CC8 and its dataflow to WTP-record+0x68.
- Repository root H3C_AC_REVERSE_PHASE03_CHECKPOINT_20261211.md: original checkpoint of the extraction-tool blocker and pending static-analysis questions.

## Hash records

See manifest/firmware-and-elf-manifest.md. The three firmware ZIPs and three extracted firmware image BIN files were freshly hashed in the 2026-12-11 analysis container. Primary executable ELF hashes for H100 AC, H200 AC and A200G WTP are older recorded values and require fresh extraction verification.

## Reports versus raw disassembly

The five files under reports/ are existing reverse-engineering reports preserved from the Library. The original text disassemblies (for example AC_H100_load0_disasm.txt and WTP_full_disasm.txt), extracted /bin/AC and /bin/WTP, symbol-table dumps and relocation dumps were not present in the current container inventory and have not been uploaded. Do not claim these raw outputs are safely cached. They must be regenerated from firmware once a SquashFS extractor is available, then uploaded as separate artifacts with hashes and tool-version metadata.

## Next operation

1. Restore a SquashFS extractor and disassembler toolchain.
2. Extract H100 and H200 root filesystems; verify /bin/AC against the ELF reference hashes.
3. Generate and save separate H100/H200 disassembly, dynamic symbol, relocation and string-reference outputs.
4. Extract A200G WTP and save corresponding artifacts.
5. Continue Phase 03 without repeating Phase 02; verify the complete ctx+0x2CC8 list initialization path and H200 equivalence.