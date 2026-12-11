#!/usr/bin/env python3
"""Patch QEMU 8.2.2 linux-user for the A200G's legacy uClibc/LinuxThreads clone flags.

This is an emulator-only compatibility translation. It does not patch the
A200G WTP firmware or the AC being built.
"""
from pathlib import Path
import sys

if len(sys.argv) != 2:
    raise SystemExit("usage: patch_qemu_mipsel_linuxthreads.py <qemu-source>/linux-user/syscall.c")

path = Path(sys.argv[1])
source = path.read_text()
needle = "    flags &= ~CLONE_IGNORED_FLAGS;\n"
insert = """\
    /*
     * QEMU linux-user models CLONE_VM tasks using NPTL semantics. The original
     * A200G V100R005 WTP uses an older uClibc/LinuxThreads manager clone:
     * CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND, without CLONE_THREAD or
     * CLONE_SYSVSEM. QEMU otherwise rejects this legacy combination with
     * EINVAL before the WTP reaches its CAPWAP receive loop. In this
     * emulator-only mode, translate that exact MIPS O32 combination to the
     * supported QEMU thread model. No WTP or AC firmware/source is changed.
     */
#if defined(TARGET_MIPS) && TARGET_ABI_BITS == 32
    if ((flags & (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND)) ==
        (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND) &&
        !(flags & (CLONE_THREAD | CLONE_SYSVSEM))) {
        flags |= CLONE_THREAD | CLONE_SYSVSEM;
    }
#endif

"""
if source.count(needle) != 1:
    raise SystemExit(f"expected one clone-flag insertion point, found {source.count(needle)}")
if "A200G V100R005 WTP uses an older uClibc/LinuxThreads" in source:
    print("PASS: QEMU LinuxThreads compatibility patch already applied")
else:
    source = source.replace(needle, needle + insert, 1)
    path.write_text(source)
    print("PATCHED: QEMU 8.2.2 now translates the exact legacy MIPS O32 LinuxThreads clone flags")
check = path.read_text()
assert "flags |= CLONE_THREAD | CLONE_SYSVSEM;" in check
assert "#if defined(TARGET_MIPS) && TARGET_ABI_BITS == 32" in check
print("PASS: emulator-only compatibility guard verified")
