#!/usr/bin/env python3
"""Verify timer arm order and failure handling for every AC Run transition."""
from pathlib import Path
import re
import sys

if len(sys.argv) != 2:
    raise SystemExit("usage: check_a200g_initial_neighbor_dead_timer_f1.py <source-dir>")
root = Path(sys.argv[1]).resolve()
source = (root / "ACDataCheckState.c").read_text(encoding="utf-8")
header = (root / "CWAC.h").read_text(encoding="utf-8")
start = source.index("CWBool ACEnterDataCheck(")
end = source.find("\n}", start)
if end < 0:
    raise SystemExit("FAIL: ACEnterDataCheck function boundary not found")
body = source[start:end]

send = body.find("CWACSendFragments(WTPIndex)")
arm = body.find("CWStartNeighborDeadTimer(WTPIndex)")
run_candidates = [x for x in (
    body.find("A200GBootstrapSetWTPState(WTPIndex, CW_ENTER_RUN)"),
    body.find("gWTPs[WTPIndex].currentState = CW_ENTER_RUN"),
) if x >= 0]
run = min(run_candidates) if run_candidates else -1
if min(send, arm, run) < 0 or not send < arm < run:
    raise SystemExit("FAIL: expected order is response send -> NeighborDead arm -> publish RUN")
if "initial NeighborDead timer armed" not in body:
    raise SystemExit("FAIL: timer success diagnostic is missing")
if "failed to arm initial NeighborDead timer" not in body or "CWCloseThread();" not in body[arm:run]:
    raise SystemExit("FAIL: timer creation failure must request worker-owned close")
if "CWBool CWStartNeighborDeadTimer(int WTPIndex);" not in header:
    raise SystemExit("FAIL: shared timer declaration missing")
if re.search(r"/\\*\\s*if\\s*\\(!CWErr\\(CWACRequestTimer\\(gCWNeighborDeadInterval", body):
    raise SystemExit("FAIL: obsolete commented-out NeighborDead timer block remains")
print("PASS: Change State Response send -> NeighborDead timer arm -> RUN transition")
