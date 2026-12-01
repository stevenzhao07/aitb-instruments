#!/usr/bin/env python3
"""Negative control for the reference-implementation channel.

Copies the 0.5.7 candidate, appends one byte to a file of case 01 (a correct
package), and runs the reference implementation over the copy. It must drop
from 59/59 to 58/59. If it still says 59/59, the reference channel cannot
tell a broken package from a good one and this exits 1.
"""
import json, pathlib, re, shutil, subprocess, sys, tempfile

BENCH = pathlib.Path(r"D:/Workbuddy/00-总控台/bench")
BUILD = BENCH / "out" / "uibc-conformance-corpus-r67"
DRIVER = BENCH / "tools" / "refimpl_suite.py"


def main():
    scratch = pathlib.Path(tempfile.mkdtemp(prefix="uibc-refimpl-negctl-"))
    copy = scratch / "suite"
    shutil.copytree(BUILD, copy)
    victim = next(p for p in (copy / "cases" / "01-the-shipped-package-untouched").rglob("*")
                  if p.is_file())
    victim.write_bytes(victim.read_bytes() + b"\n#negctl\n")

    r = subprocess.run([sys.executable, str(DRIVER), str(copy)],
                       capture_output=True, text=True, encoding="utf-8")
    out = (r.stdout or "") + (r.stderr or "")
    total = sum(1 for p in (copy / "cases").iterdir() if p.is_dir())
    ok = f"参考实现一致 {total - 1}/{total}" in out
    print((f"NEGCTL OK refimpl={total - 1}-of-{total} rc={r.returncode}") if ok
          else f"NEGCTL FAIL refimpl-blind rc={r.returncode} out={out[-300:]}")
    shutil.rmtree(scratch, ignore_errors=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
