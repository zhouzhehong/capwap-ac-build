# A200G Run-State + WLAN integrated candidate

Date: 2026-12-08

## Purpose

This is the consolidated source candidate based on the latest Experiment-A full-repair package. It integrates the A200G Run-State handlers and the native Realtek WLAN batch path in one build. It is source-only; it is not yet a board-release binary.

## Firmware reverse-engineering basis

The supplied A200G V100R005 firmware was extracted from the Library archive. `/bin/WTP` is an ELF32 little-endian MIPS32r2/O32 executable, 329,527 bytes, SHA-256:

`8a436e760d4e58f75ded310bb9470ee6d1e4c72e14f96563203edc045adbc58b`

Static disassembly (not dynamic execution) established:

- The Run-State receive dispatcher has dedicated A200G vendor-message branches.
- The WTP's Site Survey serializer emits `0xFDED` elements. Their values begin with `radio_id:u8`, `record_count:u8`, followed by 42-byte records (`BSSID[6]`, `SSID[32]`, 4 opaque bytes). The physical Experiment-A summary's value lengths 1010 and 254 match `2 + 24*42` and `2 + 6*42` respectively.
- The WTP's incoming outer Type 138 handler is labelled `APINFO` and parses a Result Code element (Type 33). The physical AP stalled when the AC suppressed its Type 138 response; this candidate validates Type 137 first, then replies Type 138 / Result Code Success with the same sequence number.
- In the opposite direction, the WTP's incoming outer Type 139 handler is labelled `WIRING_CONFIGURE_REQUEST`. That is not enough to rename the observed AP-to-AC Type 139 packet; the captured AP-to-AC Type 139 contains a Result Code element (Type 33, value 0). The AC parser therefore stores it as a direction-neutral Type-139 result and does not send a Type 140 reply. Do not confuse this with the WTP's standard Reset Request path, which is outer Type 17.
- Type 141 is the AP's port-status report. Element 59 (and optional 66) is parsed and the AC returns Type 142 with a Result Code. This matches the H100 AC's Type-141 parsing / Type-142 response pattern.
- The native Realtek WLAN batch element is Type 65009 (`0xFDF1`), with two radio blocks (`0xA44` bytes each), eight WLAN slots per radio (`0x144` bytes each), total payload `0x1488` (5256 bytes). The AP's WTP disassembly leads from this parser to its SSID-apply path. The AC builder uses the firmware-derived offsets and serializes integer fields in network byte order.

The H100 V100R016 AC was also statically disassembled. It was not dynamically run. H100 is used as a cross-check for Site Survey caching and Type 141/142 behavior, not as a substitute for A200G-specific dispatch semantics.

## Implemented in this source candidate

1. **Type 137 Site Survey**
   - Bounds-checks all TLV headers and values.
   - Validates `0xFDED` records against `2 + count*42`.
   - Allows up to two distinct radio IDs and bounds record count / aggregate payload size.
   - Caches raw data and decoded BSSID/SSID/opaque fields per WTP session.
   - Replaces the cache only after the complete report validates; malformed reports do not destroy the last valid cache.
   - Responds with Type 138 / Result Code Success only after parsing and caching succeeds.

2. **Type 139 result**
   - Requires exactly one Result Code TLV 33 of four bytes.
   - Stores the result per WTP session.
   - Does not fabricate a Type 140 response.

3. **Type 141 / Type 142 port status**
   - Parses Type 59 and optional Type 66 with strict bounds and duplicate checks.
   - Saves parsed port status per WTP session.
   - Returns Type 142 with Result Code Success.

4. **Automatic WLAN configuration**
   - After a valid Type-137 report and successful Type-139 result, queues the A200G native Type-65009 batch.
   - Type 141 can provide a retry opportunity only after the successful Site-Survey / Type-139 exchange. An early Type 141 poll must not trigger WLAN transmission; the physical capture shows that Type 141 can appear before Type 137.
   - Sends the Type-65009 element inside a Configure Update Request using the A200G RFC0 numbering (outer Type 7; expects Type 8 response).
   - Marks the matching update pending before the first UDP send; marks it applied only after a successful Type-8 response.
   - Uses the session path MTU and the existing CAPWAP fragmentation path for the 5256-byte batch.

5. **Run-State lifecycle**
   - Frees Site Survey cache and resets Type-139 / port-status / WLAN one-shot state when the WTP session slot is reset/reused.

6. **Previous fixes retained**
   - Experiment-A complete repair baseline, including bootstrap configuration, runtime-only AP `acinfo` re-arm, Telnet handling fixes, UDP/5246 startup gate, Configure request numbering compatibility, and the existing Configure parser hardening.
   - `config.ac` and the required `settings.ac.txt` remain in the package.

## WLAN configuration file

The AC reads `rtk.conf` relative to its working directory. The package includes a copy named `rtk.conf` with `rtk_enable=0`; it is deliberately disabled and contains example placeholders only.

Before enabling WLAN on the staging AC, replace the example values with the intended real SSIDs and passwords, then set `rtk_enable=1`. WPA/WPA2 passwords must be 8–63 characters. Both 2.4 GHz and 5 GHz SSIDs are required. Do not deploy the placeholder credentials.

`config.ac`, `settings.ac.txt`, and `rtk.conf` must be in the same working directory as the candidate AC binary. `settings.ac.txt` is required by this tree; omitting it can result in a silent startup failure.

## Verification performed in this environment

- Site Survey parser unit tests with GCC AddressSanitizer + UndefinedBehaviorSanitizer: PASS (3 groups).
- Type-139 / port-status parser unit tests with GCC AddressSanitizer + UndefinedBehaviorSanitizer: PASS (3 groups).
- Bootstrap/Telnet worker tests with GCC AddressSanitizer + UndefinedBehaviorSanitizer: PASS.
- CAPWAP enum check: PASS; RFC0 Configure Request/Response = 5/6 and Image Data = 15/16.
- A200G source integration guard: PASS, all 109 checks.
- Type-65009 layout/offset/fragmentation checks: PASS.
- Full AC host build/link: PASS. This was an x86-64 Linux host binary, not the target MIPS executable. The host-only profile still emits existing libnl forward-declaration warnings; the build has no compile/link errors.
- Captured base-session UDP replay: PASS, 10/10 expected Discovery, Join, Configure, Change State, and synthetic Echo checks. This replay does **not** contain the new Type-137/138/139/141/142 exchange or the Type-65009 AP response path.

## Not yet verified / release blockers

- No MIPS little-endian cross-build was possible in this environment; no suitable `mipsel_24kc` toolchain is installed here.
- No QEMU execution of the original A200G WTP or H100 AC was performed. Firmware analysis is static disassembly.
- The Library has the physical run-A evidence summary but not the raw 1291-byte Type-137 PCAP payload. The record schema is grounded in the A200G WTP serializer disassembly and the reported element lengths, but there has been no byte-for-byte replay of the run-A packet in this environment.
- No physical AP test has yet confirmed acceptance of Type 138 Success, Type 142 Success, or Type-65009 Configure Update in this new candidate.
- No real SSID/password was provided. The included `rtk.conf` is disabled by default.

Therefore this is the integrated candidate for DeepSeek's independent audit and MIPS build, not a claim of completed production rollout. Keep the production AC and AP configuration untouched until staging validation passes.