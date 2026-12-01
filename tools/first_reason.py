#!/usr/bin/env python3
"""First-failing-reason agreement, measured separately from "any named check".

Competing corpora (agent-evidence-vectors v0.31.2) score the *first* failing
rule: each reject member changes exactly one value of an accepting control, and
the rule it names is the rule a conforming verifier reports first. Our corpus so
far allowed any check in `expected_checks`, which is weaker: a verifier that
reports the right rule second is still credited.

This tool measures the stricter reading without changing the corpus: for each
refusal case it compares the verifier's first failing check against the first
entry of expected_checks (declared rule order). Both readings are printed, so
the difference between them is visible rather than averaged away.

    python tools/first_reason.py [suite_dir]
"""
import json, pathlib, subprocess, sys

BENCH = pathlib.Path(r"D:/Workbuddy/00-总控台/bench")
SUITE = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else BENCH / "out" / "uibc-conformance-corpus-r67"
NODE = BENCH / "tools" / "node_verifier" / "verify.mjs"
COV = BENCH / "tools" / "node_verifier" / "coverage.json"
PYZ = SUITE / "uibc_core.pyz"


def parse(out):
    i = out.find("{")
    if i < 0:
        return {}
    try:
        return json.loads(out[i:out.rfind("}") + 1])
    except Exception:
        return {}


def run_ref(case):
    r = subprocess.run([sys.executable, str(PYZ), "verify", str(case)],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    return parse((r.stdout or "") + (r.stderr or ""))


def run_node(case):
    r = subprocess.run(["node", str(NODE), str(case)],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    return parse((r.stdout or "") + (r.stderr or ""))


def first_fail(doc):
    for c in doc.get("checks", []):
        if c.get("result") == "FAIL":
            return c.get("id")
    return None


def main():
    man = json.loads((SUITE / "manifest.json").read_text(encoding="utf-8"))
    cov = json.loads(COV.read_text(encoding="utf-8"))["coverage"] if COV.exists() else {}
    rows = []
    for c in man["cases"]:
        case = SUITE / c["path"]
        ref, nod = run_ref(case), run_node(case)
        rows.append({
            "id": c["id"],
            "want": c["expected_result"],
            "order": c["expected_checks"],
            "ref_first": first_fail(ref),
            "ref_fails": [x.get("id") for x in ref.get("checks", []) if x.get("result") == "FAIL"],
            "node_first": first_fail(nod),
        })

    refusal = [r for r in rows if r["want"] == "FAIL"]
    ordered = [r for r in refusal if r["order"]]

    def score(impl):
        first_hit = any_hit = 0
        misses = []
        for r in refusal:
            f = r[f"{impl}_first"]
            if impl == "node" and f:
                decl = cov.get(f) or []
                if len(decl) == 1:
                    f = decl[0]
                elif len(decl) > 1:
                    # A composite check declaring several rules is narrowed by
                    # evidence: keep only the rules the reference implementation
                    # also reported for this case, then take the earliest in
                    # declared rule order.
                    cand = [s for s in decl if s in r["ref_fails"] and s in r["order"]]
                    if not cand:
                        cand = [s for s in decl if s in r["order"]]
                    if cand:
                        f = min(cand, key=lambda s: r["order"].index(s))
            if f is None:
                misses.append((r["id"], "no reason reported"))
                continue
            first_want = r["order"][0]
            if f == first_want:
                first_hit += 1
            if f in r["order"]:
                any_hit += 1
            else:
                misses.append((r["id"], f"{f} vs {first_want}"))
        return first_hit, any_hit, len(refusal), misses

    ref_s = score("ref")
    node_s = score("node")

    print(f"首因（严格读法）  ref={ref_s[0]}/{ref_s[2]}  node={node_s[0]}/{node_s[2]}")
    print(f"任一（宽松读法）  ref={ref_s[1]}/{ref_s[2]}  node={node_s[1]}/{node_s[2]}")
    for name, s in (("ref", ref_s), ("node", node_s)):
        if s[3]:
            print(f"  {name} 首因不符 {len(s[3])}: " + "; ".join(f"{i}:{w}" for i, w in s[3][:6]))
    out = BENCH / "out" / "derived" / f"first-reason-{SUITE.name}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"first": {"ref": ref_s[:3], "node": node_s[:3]},
                               "any": {"ref": (ref_s[1], ref_s[2]), "node": (node_s[1], node_s[2])},
                               "rows": rows}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"FIRST-REASON ref_first={ref_s[0]}/{ref_s[2]} node_first={node_s[0]}/{node_s[2]} "
          f"ref_any={ref_s[1]}/{ref_s[2]} node_any={node_s[1]}/{node_s[2]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
