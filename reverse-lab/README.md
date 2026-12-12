# H3C AC Reverse Engineering Lab

This is an isolated work area on branch `h3c-ac-reverse-lab`; it does not modify `main`.

## Phase 03 scope
- Trace initialization and all reads/writes of H100/H200 `ctx+0x2CC8`.
- Identify the string-table origin and selection rules.
- Trace the selected value into WTP record `+0x68`.
- Compare H100 V100R016 and H200 V100R006.
- Validate Configure Response `"A200"` checks and downstream effects.

Do not repeat completed Join Request work unless a Phase 03 data-flow reference requires it.

## Firmware handling
This repository is public. Do not commit vendor firmware images or extracted proprietary ELF files.
The workflow expects private GitHub Actions secrets:
- `H100_FIRMWARE_B64`
- `H200_FIRMWARE_B64`

Secret values are never printed. The workflow stops if either secret is absent.

## Workflow
The workflow is `workflow_dispatch` only. A push to this branch does not start a runner. A maintainer can start it manually from the Actions tab after configuring the secrets.

## Evidence discipline
Tag conclusions as **Binary-verified**, **Documentation-supported**, or **Hypothesis**. Never conflate WTP Board Data, WTP Name, Vendor Specific data, `productSeries`, APDB entries, or the AC-side product-name string without proving the data flow.
