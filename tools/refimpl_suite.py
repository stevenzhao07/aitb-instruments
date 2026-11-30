#!/usr/bin/env python3
"""Run the reference implementation over a suite and compare with manifest.

Why this exists: the Node verifier gives one language's answer. A second
language is what turns "we ran it" into "two independent code paths agree".
This driver does not re-implement anything: it shells out to the shipped
zipapp (`uibc_core.pyz verify <case>`), reads the verdict it prints, and
compares it with the suite's own `expected_result`.

    python tools/refimpl_suite.py [suite_dir]

Prints: 参考实现一致 N/M | 该拒没拒 a | 误拒 b | 未定 c
Exit 0 only when every case agrees.
"""
import json, pathlib, re, subprocess, sys

BENCH = pathlib.Path(r"D:/Workbuddy/00-总控台/bench")
DEFAULT = BENCH / "out" / "uibc-conformance-0.5.7-build"
VERDICT = re.compile(r'"result"\s*:\s*"(PASS|FAIL|INCONCLUSIVE)"')
RC_MAP = {0: "PASS", 1: "INCONCLUSIVE", 2: "FAIL"}


def run_case(pyz, case_dir):
    r = subprocess.run([sys.executable, str(pyz), "verify", str(case_dir)],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    out = (r.stdout or "") + (r.stderr or "")
    m = VERDICT.search(out)
    got = m.group(1) if m else RC_MAP.get(r.returncode, "UNKNOWN")
    return got, r.returncode, out


def main():
    suite = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT
    pyz = suite / "uibc_core.pyz"
    man = json.loads((suite / "manifest.json").read_text(encoding="utf-8"))
    rows, agree, missed, false_rej = [], 0, 0, 0
    for c in man["cases"]:
        want = c["expected_result"]
        got, rc, out = run_case(pyz, suite / c["path"])
        ok = (got == want)
        agree += ok
        if not ok:
            if want == "FAIL":
                missed += 1
            elif want in ("PASS", "INCONCLUSIVE"):
                false_rej += 1
        rows.append({"id": c["id"], "want": want, "got": got, "rc": rc, "agree": ok})
    derived = BENCH / "out" / "derived"
    derived.mkdir(parents=True, exist_ok=True)
    (derived / ("refimpl-suite-" + suite.name + ".json")).write_text(
        json.dumps({"agree": agree, "total": len(rows), "rows": rows}, indent=1, ensure_ascii=False) + "\n",
        encoding="utf-8")
    print(f"参考实现一致 {agree}/{len(rows)}|该拒没拒 {missed}|误拒正确包 {false_rej}")
    for r in rows:
        if not r["agree"]:
            print(f"  失配 case {r['id']}: 期望 {r['want']}, 实得 {r['got']}, rc={r['rc']}")
    return 0 if agree == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())

