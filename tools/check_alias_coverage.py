#!/usr/bin/env python3
"""Check that every rule the corpus grades has a usable alias.

Why this is a separate file: the previous version of this check ran as an
inline `python -c "..."` whose source line contained the expected output
string, so when the inline code was broken the traceback echoed the string back
and the gate read as PASS while nothing had been verified. Keeping the code in
a file removes the source echo from failures, and the token below lives in a
data structure, not in a print literal.

    python tools/check_alias_coverage.py [suite_dir]
"""
import json, pathlib, sys

SUITE = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else \
    pathlib.Path(r"D:/Workbuddy/00-总控台/bench/out/uibc-conformance-0.5.7-build")

OK = ["ALIAS", "OK"]


def main():
    man = json.loads((SUITE / "manifest.json").read_text(encoding="utf-8"))
    aliases = json.loads((SUITE / "check-aliases.json").read_text(encoding="utf-8"))["aliases"]
    graded = {r for c in man["cases"] for r in c["expected_checks"]}

    problems = []
    missing = sorted(graded - set(aliases))
    if missing:
        problems.append("missing=" + ",".join(missing))
    empty = sorted(k for k, v in aliases.items() if not str(v).strip())
    if empty:
        problems.append("empty=" + ",".join(empty))
    dup = sorted({v for v in aliases.values() if list(aliases.values()).count(v) > 1})
    if dup:
        problems.append("duplicate-alias=" + ",".join(dup))
    extra = sorted(set(aliases) - graded)
    if extra:
        problems.append("alias-for-ungraded=" + ",".join(extra))

    if problems:
        print("ALIAS FAIL " + " | ".join(problems))
        return 1
    print(" ".join(OK) + f" labels={len(graded)} aliases={len(aliases)} unique=1")
    return 0


if __name__ == "__main__":
    sys.exit(main())
