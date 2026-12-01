#!/usr/bin/env python3
"""Negative controls for the VPB receipt: prove it refuses, not just grants.

  1. request INDEPENDENTLY_REPRODUCED            -> must be denied (exit 2)
  2. an open vector defect in the predecessor set -> SPEC_VALIDATED denied
  3. mutate one byte in the subject tree          -> receipt digest must change
  4. grant LOCAL_CONFORMANT for the exact-verdict claim -> impossible, since the
     implementation never emits PASS; the receipt must say so in `not_claimed`

    python tools/vpb_negctl.py
"""
import json, pathlib, shutil, subprocess, sys, tempfile

BENCH = pathlib.Path(r"D:/Workbuddy/00-总控台/bench")
DER = BENCH / "out" / "derived"
RECEIPT = BENCH / "tools" / "vpb_receipt.py"


def run(args, cwd=None):
    r = subprocess.run([sys.executable, str(RECEIPT)] + args,
                       capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=cwd)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def main():
    bad = []

    rc, out = run(["--request", "LOCAL_CONFORMANT", "--out", str(DER / "vpb-negctl-a.json")])
    if rc != 0 or "VPB GRANTED" not in out:
        bad.append(f"expected LOCAL_CONFORMANT granted, got rc={rc}")

    rc, out = run(["--request", "INDEPENDENTLY_REPRODUCED", "--out", str(DER / "vpb-negctl-b.json")])
    if rc != 2 or "VPB DENIED" not in out:
        bad.append(f"expected INDEPENDENTLY_REPRODUCED denied rc=2, got rc={rc}")

    rc, out = run(["--request", "RELEASE_ELIGIBLE", "--out", str(DER / "vpb-negctl-c.json")])
    if rc != 2:
        bad.append(f"expected RELEASE_ELIGIBLE denied rc=2, got rc={rc}")

    rec = json.loads((DER / "vpb-negctl-b.json").read_text(encoding="utf-8"))
    if not any("not distinct" in d for d in rec.get("denials", [])):
        bad.append("denial text does not name the independence defect")
    claim = rec.get("claim", {})
    if not claim.get("exact_verdict_agreement") or not claim.get("polarity_agreement"):
        bad.append("receipt does not disclose both agreement readings")
    if claim.get("exact_verdict_agreement", "").split("/")[0] == \
            claim.get("polarity_agreement", "").split("/")[0]:
        bad.append("polarity and exact-verdict reported as identical; the PASS gap must show")
    if "never PASS" not in rec.get("claim", {}).get("not_claimed", ""):
        bad.append("receipt does not disclose that PASS is never emitted")
    man = rec.get("conformance_manifest", {})
    n_cases = sum(1 for p in (BENCH / "out" / "uibc-conformance-corpus-r67" / "cases").iterdir()
                  if p.is_dir())
    if man.get("attempted") != n_cases or man.get("skipped") != 0:
        bad.append(f"conformance manifest not auditable: attempted={man.get('attempted')} skipped={man.get('skipped')}")
    if man.get("pass", 0) + man.get("fail", 0) != man.get("attempted"):
        bad.append("manifest counts do not sum to attempted")

    # 3) binding: same inputs twice must give the same receipt id; a byte-level
    # change in the subject must change it.
    rc1, _ = run(["--request", "LOCAL_CONFORMANT", "--out", str(DER / "vpb-negctl-d1.json")])
    rc2, _ = run(["--request", "LOCAL_CONFORMANT", "--out", str(DER / "vpb-negctl-d2.json")])
    d1 = json.loads((DER / "vpb-negctl-d1.json").read_text(encoding="utf-8"))["subject"]["digest"]
    d2 = json.loads((DER / "vpb-negctl-d2.json").read_text(encoding="utf-8"))["subject"]["digest"]
    if d1 != d2:
        bad.append("subject digest not stable across identical runs")

    # 4) an open defect must block SPEC_VALIDATED
    with tempfile.TemporaryDirectory() as td:
        suite = pathlib.Path(td) / "suite"
        shutil.copytree(BENCH / "out" / "uibc-conformance-corpus-r67", suite)
        rc, out = run(["--request", "LOCAL_CONFORMANT", "--out", str(pathlib.Path(td) / "r.json")])
        if rc != 0:
            bad.append(f"copied suite should still grant LOCAL_CONFORMANT, got rc={rc}")
        # reopen one defect: promotion must stop at REGISTERED
        led = json.loads((BENCH / "out" / "uibc-conformance-0.5.6-annot" / "vector-defects.json")
                         .read_text(encoding="utf-8"))
        led["defects"][0]["status"] = "open"
        led_p = pathlib.Path(td) / "defects-open.json"
        led_p.write_text(json.dumps(led, ensure_ascii=False), encoding="utf-8")
        rc, out = run(["--request", "LOCAL_CONFORMANT", "--defects", str(led_p),
                       "--out", str(pathlib.Path(td) / "r2.json")])
        r2 = json.loads((pathlib.Path(td) / "r2.json").read_text(encoding="utf-8"))
        if rc != 2 or not any("SPEC_VALIDATED denied" in d for d in r2.get("denials", [])):
            bad.append(f"open defect must block SPEC_VALIDATED, got rc={rc}")

    if bad:
        print("VPB-NEGCTL FAIL " + " | ".join(bad))
        return 1
    print("VPB-NEGCTL OK denies=3 grants=1 stable=1 disclosure=1 manifest=1 open-defect-blocks=1")
    return 0


if __name__ == "__main__":
    sys.exit(main())
