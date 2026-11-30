#!/usr/bin/env python3
"""Negative control for corpus-health: prove the tree check actually fires.

Copies the frozen corpus to a scratch directory, changes exactly one byte in
one file, and runs verify_tree.py against the copy with UIBC_CORPUS_ROOT
pointed at it. The check must report TREE CHANGED and exit non-zero.

If the copy still verifies as TREE OK, the gate is blind and this tool exits
1 with NEGCTL FAIL. Prints NEGCTL OK only when detection is demonstrated.
"""
import os, pathlib, shutil, subprocess, sys, tempfile

ROOT = pathlib.Path(r"D:/Workbuddy/00-总控台/bench/out/uibc-conformance-0.5.6")
TOOL = pathlib.Path(r"D:/Workbuddy/00-总控台/bench/out/uibc-conformance-0.5.6-annot/verify_tree.py")


def main():
    scratch = pathlib.Path(tempfile.mkdtemp(prefix="uibc-corpus-negctl-"))
    copy = scratch / "corpus"
    shutil.copytree(ROOT, copy)

    victim = copy / "expected.json"
    raw = victim.read_bytes()
    # 改一个字节：把正文里第一个 '5' 改成 '6'，文件仍是合法 UTF-8，但哈希必变
    idx = raw.index(b"5")
    victim.write_bytes(raw[:idx] + b"6" + raw[idx + 1:])

    env = dict(os.environ, UIBC_CORPUS_ROOT=str(copy))
    r = subprocess.run([sys.executable, str(TOOL)], capture_output=True, text=True, env=env)
    out = r.stdout + r.stderr
    detected = ("TREE CHANGED" in out) and (r.returncode != 0)
    print(("NEGCTL OK detected=tree-changed rc=%d" % r.returncode) if detected
          else ("NEGCTL FAIL gate-blind rc=%d out=%s" % (r.returncode, out[:400])))
    shutil.rmtree(scratch, ignore_errors=True)
    return 0 if detected else 1


if __name__ == "__main__":
    sys.exit(main())
