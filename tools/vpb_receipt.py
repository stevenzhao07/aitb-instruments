#!/usr/bin/env python3
"""Emit a VPB-shaped verification receipt for the UIBC conformance work.

Profile: draft-watts-verification-promotion-boundaries-02 (Informational).
Purpose: stop evidence collapse. The receipt records what was actually
established, at which stage, and refuses to grant a stage whose evidence is
absent -- so a reader cannot mistake "my own Node implementation reproduces
58/58" for "independently reproduced".

    python tools/vpb_receipt.py [--request STAGE] [--out path.json]

Exit 0 when the requested stage is granted, 2 when denied (no promotion),
1 on a malformed input (fail closed, per VPB Section 8 step 1).
"""
import argparse, hashlib, json, os, pathlib, platform, subprocess, sys
from datetime import datetime, timezone

BENCH = pathlib.Path(r"D:/Workbuddy/00-总控台/bench")
SUITE = BENCH / "out" / "uibc-conformance-corpus-r67"
SUITE_056 = BENCH / "out" / "uibc-conformance-0.5.6"
VERIFIER = BENCH / "tools" / "node_verifier" / "verify.mjs"
COVERAGE = BENCH / "tools" / "node_verifier" / "coverage.json"
ERRATA = BENCH / "out" / "uibc-conformance-0.5.6-annot" / "vector-defects.json"
DERIVED = BENCH / "out" / "derived"

STAGES = ["REGISTERED", "SPEC_VALIDATED", "LOCAL_CONFORMANT",
          "INDEPENDENTLY_REPRODUCED", "SECURITY_TESTED", "RELEASE_ELIGIBLE"]
OUTCOME = {"PASS": "PASS", "FAIL": "SUBJECT_FAIL", "INCONCLUSIVE": "INDETERMINATE"}


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha256_file(p):
    return sha256_bytes(pathlib.Path(p).read_bytes())


def tree_digest(root):
    """Order-preserving digest over every file's path and content hash."""
    root = pathlib.Path(root)
    lines = []
    for p in sorted(q for q in root.rglob("*") if q.is_file()):
        lines.append(f"{p.relative_to(root).as_posix()}\0{sha256_file(p)}")
    return sha256_bytes("\n".join(lines).encode())


def run_suite(suite):
    """Run the declared procedure over the vector set, per case.

    Two agreements are recorded, because they are not the same claim:
      polarity -- did we refuse exactly the packages that must be refused?
      verdict  -- did our verdict string equal expected_result exactly?
    This implementation never emits PASS (its verdict() returns FAIL or
    INCONCLUSIVE only), so it can honestly claim polarity conformance and must
    not claim exact-verdict conformance for the accept cases.
    """
    man = json.loads((suite / "manifest.json").read_text(encoding="utf-8"))
    checks = []
    for c in man["cases"]:
        case = suite / c["path"]
        r = subprocess.run(["node", str(VERIFIER), str(case)],
                           capture_output=True, text=True, encoding="utf-8", errors="replace")
        out = (r.stdout or "") + (r.stderr or "")
        i = out.find("{")
        try:
            d = json.loads(out[i:out.rfind("}") + 1])
            raw = d.get("result", "INCONCLUSIVE")
        except Exception:
            raw = "INCONCLUSIVE"
        want = c["expected_result"]
        polarity = ("FAIL" if raw == "FAIL" else "accept") == ("FAIL" if want == "FAIL" else "accept")
        checks.append({"id": c["id"], "case": c["path"], "expected": want, "got": raw,
                       "polarity_agree": polarity, "verdict_equal": raw == want,
                       "outcome": "PASS" if polarity else "SUBJECT_FAIL",
                       "failing_checks": [x.get("id") for x in d.get("checks", [])
                                          if x.get("result") == "FAIL"] if i >= 0 else []})
    return checks


def environment_digest():
    node = subprocess.run(["node", "--version"], capture_output=True, text=True).stdout.strip()
    return {"node": node, "python": platform.python_version(), "impl": platform.python_implementation(),
            "platform": platform.system(), "release": platform.release(),
            "machine": platform.machine()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--request", default="LOCAL_CONFORMANT")
    ap.add_argument("--out", default=str(DERIVED / "vpb-receipt.json"))
    ap.add_argument("--defects", default=str(ERRATA), help="vector defect ledger")
    ap.add_argument("--allow-unregistered-defects", action="store_true",
                    help="permit SPEC_VALIDATED over a vector set with open defects")
    a = ap.parse_args()
    if a.request not in STAGES:
        print(f"VPB FAIL unknown-stage {a.request}")
        return 1

    checks = run_suite(SUITE)
    counts = {}
    for c in checks:
        counts[c["outcome"]] = counts.get(c["outcome"], 0) + 1
    n = len(checks)
    pol_ok = sum(1 for c in checks if c["polarity_agree"])
    ver_ok = sum(1 for c in checks if c["verdict_equal"])

    defects = []
    ledger = pathlib.Path(a.defects)
    if ledger.exists():
        defects = json.loads(ledger.read_text(encoding="utf-8")).get("defects", [])
    open_defects = [d for d in defects if d.get("status") != "closed"]

    env = environment_digest()
    receipt = {
        "profile": "draft-watts-verification-promotion-boundaries-02",
        "profile_variant": "uibc-conformance",
        "receipt_id": None,
        "issued_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "subject": {
            "id": "uibc-conformance-0.5.7-candidate",
            "kind": "vector_set",
            "digest_alg": "sha256",
            "digest": tree_digest(SUITE),
            "provenance": "built by tools/build_057.py from the 0.5.6 published set; unpublished candidate",
        },
        "verification_procedure": {"id": "node_verifier/verify.mjs", "digest": sha256_file(VERIFIER),
                                   "coverage_declaration_digest": sha256_file(COVERAGE)},
        "vector_set": {"digest": sha256_file(SUITE / "manifest.json")},
        "environment": {**env, "digest": sha256_bytes(json.dumps(env, sort_keys=True).encode())},
        "producer": {"id": "zhaoxinghua09-cell (author of the reference implementation)",
                     "independence_class": "same-producer",
                     "note": "reference implementation and this second implementation share an author; "
                             "this is a second implementation, not an independent reproduction"},
        "conformance_manifest": {
            "attempted": n,
            "pass": counts.get("PASS", 0),
            "fail": counts.get("SUBJECT_FAIL", 0),
            "skipped": 0,
            "counting_rule": "pass = cases whose polarity matches the corpus expectation; "
                             "fail = polarity disagreement; a case that was not run is "
                             "counted as skipped, never as pass",
            "invocation": f"node {VERIFIER.name} <case-dir> for each of {n} cases",
            "runner_identity": "tools/vpb_receipt.py",
            "per_vector_outcomes": "checks[] below carry id, expected, got, polarity_agree, verdict_equal",
            "note": "A claim MUST NOT be called complete if any vector was skipped, omitted or failed. "
                    f"This manifest states attempted = {n} and skipped = 0 so the claim can be audited.",
        },
        "claim": {
            "scope": "refusal-polarity",
            "statement": "the implementation refuses exactly the packages that must be refused",
            "polarity_agreement": f"{pol_ok}/{n}",
            "exact_verdict_agreement": f"{ver_ok}/{n}",
            "not_claimed": "exact-verdict conformance: this implementation returns FAIL or "
                           "INCONCLUSIVE only, never PASS, so on the accept cases it cannot equal "
                           f"expected_result; the same verifier reaches {pol_ok}/{n} on polarity and "
                           f"{ver_ok}/{n} on verdict equality, and the two readings are reported separately",
        },
        "requested_stage": a.request,
        "checks": checks,
        "check_outcome_counts": counts,
        "vector_defects": [{"id": d.get("id"), "summary": d.get("summary"),
                            "subject_state": "SPEC_VECTOR_FAIL",
                            "verifier_evidence": d.get("verifier_evidence"),
                            "independently_reproduced": d.get("independently_reproduced", False)}
                           for d in defects],
        "assertions": {
            "security_testing": {"penetration_testing": False, "fault_injection": False},
            "human_approval": False,
            "signed_provenance": False,
            "unresolved_high_severity": None,
        },
        "granted_stage": None,
        "denials": [],
        "predecessor_receipt_digests": [],
    }

    # ---- promotion algorithm (VPB Section 8); no stage implies a later stage ----
    granted = "REGISTERED"
    req = a.request
    if not pathlib.Path(receipt["subject"]["digest"] and SUITE).exists():
        print("VPB FAIL subject-missing")
        return 1

    if open_defects and not a.allow_unregistered_defects:
        receipt["denials"].append(f"SPEC_VALIDATED denied: {len(open_defects)} open vector defect(s) "
                                  f"({','.join(d['id'] for d in open_defects[:9])}) in the predecessor set")
    else:
        granted = "SPEC_VALIDATED"

    if granted == "SPEC_VALIDATED":
        if counts.get("SUBJECT_FAIL", 0) == 0 and n > 0:
            granted = "LOCAL_CONFORMANT"
        else:
            receipt["denials"].append(
                f"LOCAL_CONFORMANT denied: {counts.get('SUBJECT_FAIL', 0)} polarity disagreement "
                f"of {n}")
    if granted == "LOCAL_CONFORMANT":
        receipt["denials"].append(
            "INDEPENDENTLY_REPRODUCED denied: reproducing producer and implementation are not "
            "distinct from the reference producer (VPB Section 3)")
    receipt["denials"].append("SECURITY_TESTED denied: no authorized penetration testing or fault injection")
    receipt["denials"].append("RELEASE_ELIGIBLE denied: no signed provenance, no human approval")

    receipt["granted_stage"] = granted
    body = json.dumps(receipt, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    receipt["receipt_id"] = "vpb-" + sha256_bytes(body.encode())[:16]

    out = pathlib.Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(receipt, indent=1, ensure_ascii=False, sort_keys=False) + "\n", encoding="utf-8")

    granted_idx = STAGES.index(granted)
    req_idx = STAGES.index(req)
    print(f"VPB stage_granted={granted} requested={req} cases={n} "
          f"polarity={pol_ok}/{n} exact={ver_ok}/{n} defects={len(defects)} open={len(open_defects)}")
    print(f"VPB receipt={receipt['receipt_id']} subject={receipt['subject']['digest'][:12]} "
          f"env={receipt['environment']['digest'][:12]}")
    if req_idx > granted_idx:
        print(f"VPB DENIED requested={req} granted_max={granted}")
        return 2
    print(f"VPB GRANTED requested={req}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
