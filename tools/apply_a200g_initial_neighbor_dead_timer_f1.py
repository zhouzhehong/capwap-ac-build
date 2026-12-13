#!/usr/bin/env python3
"""Idempotently arm the AC NeighborDead timer before publishing WTP RUN."""
from pathlib import Path
import sys

if len(sys.argv) != 2:
    raise SystemExit("usage: apply_a200g_initial_neighbor_dead_timer_f1.py <source-dir>")
root = Path(sys.argv[1]).resolve()
source_path = root / "ACDataCheckState.c"
header_path = root / "CWAC.h"
if not source_path.is_file() or not header_path.is_file():
    raise SystemExit("FAIL: expected ACDataCheckState.c and CWAC.h in source directory")

source = source_path.read_text(encoding="utf-8")
fn_start = source.find("CWBool ACEnterDataCheck(")
fn_end = source.find("\n}", fn_start)
if fn_start < 0 or fn_end < 0:
    raise SystemExit("FAIL: cannot locate ACEnterDataCheck function")
body = source[fn_start:fn_end]

arm_log = 'CWLog("SESS[%d] initial NeighborDead timer armed (%ds) after Change State Event Response"'
if arm_log in body:
    print("PASS: F1 NeighborDead timer arm already present")
else:
    marker_start = source.find("/* Start NeighbourDeadInterval timer */", fn_start, fn_end)
    marker_end = source.find('\tCWLog("Change State Event Response Sent");', marker_start, fn_end)
    if marker_start < 0 or marker_end < 0:
        raise SystemExit("FAIL: expected legacy NeighborDead timer placeholder not found; refusing blind edit")
    legacy_block = source[marker_start:marker_end]
    if "CWACRequestTimer(gCWNeighborDeadInterval" not in legacy_block:
        raise SystemExit("FAIL: NeighborDead placeholder has an unknown form; refusing blind edit")
    replacement = """/* The Change State Pending timer was cancelled above.  Arm the
\t * NeighborDead timer before publishing RUN so a WTP that goes silent
\t * immediately after Change State Event Response cannot retain this slot
\t * forever.  Previously this timer arm was commented out; the first later
\t * Run-state request was expected to arm it as a side effect, which fails
\t * for silent/retrying A200G peers. */
\tif (!CWStartNeighborDeadTimer(WTPIndex)) {
\t\tCWLog("SESS[%d] failed to arm initial NeighborDead timer after Change State Event Response",
\t\t      WTPIndex);
\t\tCWCloseThread();
\t\treturn CW_FALSE;
\t}
\tCWLog("SESS[%d] initial NeighborDead timer armed (%ds) after Change State Event Response",
\t      WTPIndex, gCWNeighborDeadInterval);
\t
\t"""
    source = source[:marker_start] + replacement + source[marker_end:]
    source_path.write_text(source, encoding="utf-8", newline="\n")
    print("PATCHED: initial NeighborDead timer now arms after Change State Event Response")

header = header_path.read_text(encoding="utf-8")
anchor = "CWBool ACEnterRun(int WTPIndex, CWProtocolMessage *msgPtr, CWBool dataFlag);"
decls = """/* Run-state liveness timer.  ACEnterDataCheck arms this immediately after
 * sending Change State Event Response; ACEnterRun restarts it on valid WTP
 * control requests. */
CWBool CWStartNeighborDeadTimer(int WTPIndex);
CWBool CWRestartNeighborDeadTimer(int WTPIndex);"""
if "CWBool CWStartNeighborDeadTimer(int WTPIndex);" not in header:
    if anchor not in header:
        raise SystemExit("FAIL: CWAC.h state-function declaration anchor not found")
    header = header.replace(anchor, anchor + "\n" + decls, 1)
    header_path.write_text(header, encoding="utf-8", newline="\n")
    print("PATCHED: shared Run-state timer declarations added to CWAC.h")
else:
    print("PASS: Run-state timer declaration already present")
