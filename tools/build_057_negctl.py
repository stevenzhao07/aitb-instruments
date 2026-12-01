#!/usr/bin/env python3
"""Negative control for the 0.5.7 build gate: break one case, expect disagreement.

Copies out/uibc-conformance-corpus-r67 to a scratch dir, corrupts one file of
case 01 (a correct package), and runs the Node verifier on the copy. The
verifier must now report (n-1)/n instead of n/n — if it still reports 59/59,
the gate cannot tell a broken corpus from a good one and this exits 1.
"""
import json, os, pathlib, shutil, subprocess, sys, tempfile

BENCH = pathlib.Path(r"D:/Workbuddy/00-总控台/bench")
BUILD = BENCH / "out" / "uibc-conformance-corpus-r67"
VERIFY = BENCH / "tools" / "node_verifier" / "verify.mjs"


def main():
    scratch = pathlib.Path(tempfile.mkdtemp(prefix="uibc-057-negctl-"))
    copy = scratch / "suite"
    shutil.copytree(BUILD, copy)

    victim = next(p for p in (copy / "cases" / "01-the-shipped-package-untouched").rglob("*")
                  if p.is_file())
    victim.write_bytes(victim.read_bytes() + b"\n#negctl\n")

    r = subprocess.run(["node", str(VERIFY), "--suite", str(copy)],
                       capture_output=True, text=True, encoding="utf-8")
    out = (r.stdout or "") + (r.stderr or "")
    total = sum(1 for p in (copy / "cases").iterdir() if p.is_dir())
    ok = f"极性一致 {total - 1}/{total}" in out
    print((f"NEGCTL OK detected={total - 1}-of-{total} rc={r.returncode}") if ok
          else f"NEGCTL FAIL gate-blind rc={r.returncode} out={out[-300:]}")
    shutil.rmtree(scratch, ignore_errors=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
