# H3C AC reverse engineering — Phase 02 Join Request result

Date: 2026-12-11
Status: Completed as a static-analysis work item in the preceding session. This is a reconstructed continuity note; the original full raw disassembly text is not included here.

## Scope

A200G V100R005 WTP Join Request assembly was compared with H100 V100R016 and H200 V100R006 AC Join Request parsers. The goal was to identify real on-wire message and element numbers, not infer their meaning from function names.

## Outer control message

Reported call chain:
- A200G Join Request assembler: 0x416C04
- message assembler: 0x435AB0
- header assembler: 0x435798
- TLV assembler: 0x434FD4

The Join Request assembler passes outer message type 3; H100 Join parser 0x415F18 checks the corresponding value. This is an outer CAPWAP control-message type, not a Message Element type.

## Findings retained from the two-endpoint comparison

- The Join Request assembly is product-mode-dependent. Product mode is obtained through CFG_GetProductMode and represented by a distinct element, previously reported as type 0x0050 with a 4-byte payload.
- Product mode values 0, 1, 2 and 3 were observed as accepted by AP assembly logic. High-level mode names were deliberately not inferred without confirming the product-mode mapping.
- The same numeric TLV type may have different meanings in different product-mode branches. Examples previously recorded: 0x0038 is product serial number in modes 0/1 and WiFi Enable in mode 2; 0x0039 is RF version in modes 0/1 and channel in mode 2; 0x003A is radio count in modes 0/1 and TX power in mode 2; 0x003C is CAPWAP version in modes 0/1 and WTP type in mode 2.
- 0x0418 is emitted twice, once for each A200G radio. Each occurrence has a 5-byte payload: 1-byte radio index plus 4-byte band value. It is not one 10-byte TLV. H100 and H200 parsers consume each occurrence as a 5-byte item.
- A200G Module_Support_NumOfRadios was reported to resolve A200G product type 14 to two radios; DEF_WLAN0_BAND and DEF_WLAN1_BAND supply values through transTypeRadio.
- The 0x002C payload was checked as one byte on both sender and receiver, not four bytes.
- The variable structure in 0x0027 was reported to align between AP construction and AC parsing: byte fields, a count/flag-controlled optional 16-bit value, then a list of records. Business semantics of every record member were not fully established.
- A200G BoardData 0x0026 contains a board/model record reporting A200G. The separately constructed product serial number uses a mode-dependent element type. cwRtkWtpGetSerialNo was reported as a stub returning zero in the BoardData subrecord; this must not be misrepresented as the device's true serial number.
- 0x002D is a separate WTP host-name element and must not be conflated with BoardData model information.
- 0x01F8 capability-degree element was reported to contain the 4-byte constant 0x00100002.
- H100 and H200 Join parsers were reported to have corresponding receive paths for these elements. Unknown Join elements follow a bounded skip path in the generic parser rather than automatically causing rejection.

## Important corrections preserved

1. A previous mapping of A200G function 0x40BF84 to type 0x001C was corrected: the function constructs Location Data and supplies on-wire type 0x0024.
2. Values 17 and 21 observed in the element collection code were allocation capacities, not actual on-wire element counts.
3. Repeated 0x0418 elements are two separate TLVs, not one 10-byte TLV.
4. 0x002C receiver width is one byte.
5. Mode-specific numeric TLV values must not be assigned one fixed meaning without resolving product mode.

## Evidence addresses recorded in the preceding session

- A200G Join assembly: 0x416C04
- CWAssembleMessage: 0x435AB0
- Header serialization: 0x435798
- TLV serialization: 0x434FD4
- A200G two-radio 0x0418 construction: 0x40FEA4
- H100 Join parser: 0x415F18
- H200 Join parser: 0x415F08
- H100/H200 Radio Information parsers: 0x440540 / 0x440670, as reported in the prior analysis.

## Acceptance boundary

This file records the prior static reverse-engineering report, not a new independent re-disassembly. It does not claim original AC runtime execution, real-device validation of every Join element, or completion of Phase 03 model/APDB source tracing.

Next open task: Phase 03 — trace the AC model/name list initialization source and its exact dataflow to WTP-record offset 0x68.