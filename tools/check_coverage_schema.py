#!/usr/bin/env python3
"""Validate a coverage declaration, structurally and against the corpus.

Structural: JSON Schema (check-coverage.schema.json).
Semantic, three things a schema cannot express:
  1. every rule id the corpus grades (expected_checks) is claimable, i.e. appears
     in some check's coverage -- an uncovered rule can never be awarded a reason
     hit, so publishing it would be a trap for implementers;
  2. no declaration names a rule the corpus does not grade (a rule id typo
     silently scores as a miss);
  3. every check id a declaration mentions is a check the implementation
     actually emits -- otherwise the declaration is aspirational.

    python tools/check_coverage_schema.py [coverage.json] [suite_dir]

Prints COVERAGE OK ... / COVERAGE FAIL ...; exit 0 only when all pass.
"""
import json, pathlib, subprocess, sys

BENCH = pathlib.Path(r"D:/Workbuddy/00-总控台/bench")
COV = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else BENCH / "tools" / "node_verifier" / "coverage.json"
SUITE = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else BENCH / "out" / "uibc-conformance-corpus-r67"
SCHEMA = BENCH / "tools" / "node_verifier" / "check-coverage.schema.json"
VERIFIER = BENCH / "tools" / "node_verifier" / "verify.mjs"


def source_checks():
    """Check ids the verifier source actually constructs: add('ID', ...).

    A check can exist in code and still never fire on this suite (N0 fires only
    when a required file is missing, and no case here drops one), so existence
    must be read from the source, not from observed output.
    """
    import re
    return set(re.findall(r"add\(['\"]([A-Za-z][A-Za-z0-9_.:-]*)['\"]",
                          VERIFIER.read_text(encoding="utf-8")))


def emitted_checks(suite):
    """Check ids the implementation emits anywhere in the suite."""
    # 单案例取样会漏掉只在特定破损下才触发的检查（N0 只在缺文件时出现），
    # 因此取全部案例的并集。
    ids = set()
    for case in sorted(p for p in (suite / "cases").iterdir() if p.is_dir()):
        r = subprocess.run(["node", str(VERIFIER), str(case)],
                           capture_output=True, text=True, encoding="utf-8", errors="replace")
        out = (r.stdout or "") + (r.stderr or "")
        i = out.find("{")
        if i < 0:
            continue
        try:
            d = json.loads(out[i:out.rfind("}") + 1])
        except Exception:
            continue
        ids |= {c.get("id") for c in d.get("checks", []) if c.get("id")}
    return ids


def main():
    errs = []
    doc = json.loads(COV.read_text(encoding="utf-8"))
    try:
        import jsonschema
        jsonschema.validate(doc, json.loads(SCHEMA.read_text(encoding="utf-8")))
    except ImportError:
        errs.append("jsonschema not installed")
    except Exception as e:
        errs.append(f"schema: {str(e).splitlines()[0][:160]}")

    man = json.loads((SUITE / "manifest.json").read_text(encoding="utf-8"))
    graded = {c for e in man["cases"] for c in e["expected_checks"]}
    declared = {r for rules in doc["coverage"].values() for r in rules}

    uncovered = sorted(graded - declared)
    unknown = sorted(declared - graded)
    if uncovered:
        errs.append(f"graded-but-uncovered: {','.join(uncovered)}")
    if unknown:
        errs.append(f"declared-but-not-graded: {','.join(unknown)}")

    emitted = emitted_checks(SUITE)
    src = source_checks()
    ghost = sorted(set(doc["coverage"]) - (emitted | src))
    if ghost:
        errs.append(f"declared-checks-not-in-source: {','.join(ghost)}")
    unseen = sorted(set(doc["coverage"]) - emitted) if emitted else []

    if errs:
        print("COVERAGE FAIL " + " | ".join(errs))
        return 1
    warn = f" not-exercised={','.join(unseen)}" if unseen else ""
    print(f"COVERAGE OK checks={len(doc['coverage'])} graded_rules={len(graded)} "
          f"covered={len(declared)} uncovered=0 not-in-source=0{warn}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
