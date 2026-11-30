#!/usr/bin/env python3
"""Completeness requirements, machine-checked (EQR section 18 / VPB section 8).

Why this file exists
--------------------
Three drafts state a completeness rule and none of them ships a way to fail it:

  EQR section 18  "A claim MUST NOT assert complete vector-profile conformance if
                   any normative vector was skipped, omitted, or failed", and the
                   manifest MUST carry corpus digest, profile id, implementation
                   digest, runner identity, runtime/OS, invocation, UTC time,
                   attempted, pass, fail and individual vector outcomes.
  VPB section 8   the conformance manifest must account for attempted, pass, fail
                   and skipped.
  GAR (audit-record draft)  the per-row table must account for every row claimed.

Writing the sentence is not enforcing it. So every requirement below has a
machine predicate AND a deliberately broken fixture that must trip it; a
requirement whose fixture does not trip is itself an untested claim.

Requirement map: presets/completeness-requirements.json is the single source of
truth for id -> clause -> predicate name; --map fails if the map and the code
drift apart.

Usage:
  python tools/completeness_check.py            # check the live receipt
  python tools/completeness_check.py --selftest # one broken fixture per requirement
  python tools/completeness_check.py --map      # requirement map consistency
Exit 0 = consistent; 1 = violation.
"""
import argparse, json, pathlib, sys

BENCH = pathlib.Path(__file__).resolve().parent.parent
CORPUS = BENCH / "out" / "uibc-conformance-0.5.7-build"
RECEIPT = BENCH / "out" / "derived" / "vpb-receipt.json"
RUN = BENCH / "out" / "derived" / "refimpl-suite-uibc-conformance-0.5.7-build.json"
REQMAP = BENCH / "presets" / "completeness-requirements.json"


def load(p):
    return json.loads(pathlib.Path(p).read_text(encoding="utf-8"))


# ---------------------------------------------------------------- predicates
# Each returns a list of (requirement_id, message). Empty list = satisfied.

def n1_arithmetic(man, ctx):
    p, f, s, a = man.get("pass"), man.get("fail"), man.get("skipped"), man.get("attempted")
    if p + f + s != a:
        return [("N1", "pass+fail+skipped=%d but attempted=%d" % (p + f + s, a))]
    return []


def n2_attempted_matches_corpus(man, ctx):
    if man.get("attempted") != len(ctx["corpus_ids"]):
        return [("N2", "attempted=%r but the corpus lists %d case(s)"
                 % (man.get("attempted"), len(ctx["corpus_ids"])))]
    return []


def n3_same_id_set(man, ctx):
    out = []
    missing = sorted(set(ctx["corpus_ids"]) - set(ctx["suite_ids"]))
    if missing:
        out.append(("N3", "%d corpus case(s) absent from the run result: %s"
                    % (len(missing), missing[:6])))
    extra = sorted(set(ctx["suite_ids"]) - set(ctx["corpus_ids"]))
    if extra:
        out.append(("N3", "run result carries %d id(s) the corpus does not list: %s"
                    % (len(extra), extra[:6])))
    return out


def _claim(man, ctx):
    return str(man.get("completeness") or ctx["rec"].get("claim", {}).get("completeness") or "")


def n4_skipped_blocks_complete(man, ctx):
    claim, skip = _claim(man, ctx), man.get("skipped") or 0
    if skip > 0 and "complete" in claim and "incomplete" not in claim:
        return [("N4", "skipped=%d but the receipt claims %r; a run with any skipped "
                 "vector must not be called complete" % (skip, claim))]
    if skip == 0 and "incomplete" in claim:
        return [("N4", "receipt says incomplete although skipped=0")]
    return []


def n5_failed_blocks_complete(man, ctx):
    claim = _claim(man, ctx)
    if (man.get("fail") or 0) > 0 and "complete" in claim and "incomplete" not in claim:
        return [("N5", "fail=%d but the receipt still claims %r" % (man["fail"], claim))]
    return []


def n6_counting_rule_stated(man, ctx):
    rule = str(man.get("counting_rule") or "")
    if "polarity" not in rule:
        return [("N6", "manifest does not state what pass counts (counting_rule=%r); "
                 "a number without that sentence is unauditable" % rule)]
    return []


def n7_fail_is_derived(man, ctx):
    want = man["attempted"] - man["pass"] - man["skipped"]
    if man["fail"] != want:
        return [("N7", "fail=%d is not attempted-pass-skipped (%d)" % (man["fail"], want))]
    return []


def n8_pass_matches_run(man, ctx):
    if ctx.get("n_agree") is not None and man.get("pass") != ctx["n_agree"]:
        return [("N8", "pass=%r but the run result has %d polarity agreement(s)"
                 % (man.get("pass"), ctx["n_agree"]))]
    return []


REQS = {"N1": n1_arithmetic, "N2": n2_attempted_matches_corpus, "N3": n3_same_id_set,
        "N4": n4_skipped_blocks_complete, "N5": n5_failed_blocks_complete,
        "N6": n6_counting_rule_stated, "N7": n7_fail_is_derived, "N8": n8_pass_matches_run}


def check(rec, corpus_ids, suite_ids, n_agree=None):
    ctx = {"rec": rec, "corpus_ids": corpus_ids, "suite_ids": suite_ids, "n_agree": n_agree}
    man = rec.get("conformance_manifest") or {}
    for k in ("attempted", "pass", "fail", "skipped"):
        v = man.get(k)
        if not isinstance(v, int) or isinstance(v, bool) or v < 0:
            return [("N0", "conformance_manifest.%s is not a non-negative integer (%r)" % (k, v))]
    problems = []
    for fn in REQS.values():
        problems.extend(fn(man, ctx))
    return problems


def corpus_ctx():
    corpus = load(CORPUS / "manifest.json")["cases"]
    ids = [c["id"] for c in corpus]
    suite = load(RUN)
    rows = suite.get("rows") or suite.get("cases") or suite.get("results") or []
    suite_ids = [str(r.get("id")) for r in rows]
    n_agree = sum(1 for r in rows if r.get("agree") is True or r.get("polarity_agree") is True)
    return ids, suite_ids, n_agree, rows


# ---------------------------------------------------------------- fixtures
def selftest():
    # Hermetic mode: the public instrument mirror ships no corpus, so when the live
    # corpus/run files are absent the fixtures are built on a synthetic id set.
    # The predicates under test are pure functions of (manifest, ctx), so a broken
    # manifest must still trip exactly the requirement it breaks.
    try:
        ids, _, n_agree, _ = corpus_ctx()
    except Exception:
        ids = ["hermetic-%02d" % i for i in range(1, 8)]
        n_agree = len(ids)   # a clean manifest must have fail=0, or N5 fires on the good case
    base = {"attempted": len(ids), "pass": n_agree, "fail": len(ids) - n_agree,
            "skipped": 0, "completeness": "complete",
            "counting_rule": "pass = polarity agreement with the corpus expectation"}
    good = {"conformance_manifest": dict(base), "claim": {}}

    fixtures = {}
    f = json.loads(json.dumps(good)); f["conformance_manifest"]["fail"] += 1
    fixtures["N1"] = (f, ids, None, ids)                   # arithmetic breaks
    f = json.loads(json.dumps(good)); fixtures["N2"] = (f, ids[:-1], n_agree, ids)
    f = json.loads(json.dumps(good)); fixtures["N3"] = (f, ids, n_agree, ids[1:])
    f = json.loads(json.dumps(good))
    f["conformance_manifest"].update({"skipped": 2, "pass": n_agree - 2,
                                      "fail": len(ids) - n_agree})
    fixtures["N4"] = (f, ids, n_agree - 2, ids)
    f = json.loads(json.dumps(good))
    f["conformance_manifest"].update({"fail": 1, "pass": n_agree - 1})
    fixtures["N5"] = (f, ids, n_agree - 1, ids)
    f = json.loads(json.dumps(good)); f["conformance_manifest"].pop("counting_rule")
    fixtures["N6"] = (f, ids, n_agree, ids)
    f = json.loads(json.dumps(good)); f["conformance_manifest"]["fail"] = base["fail"] + 1
    fixtures["N7"] = (f, ids, n_agree, ids)
    f = json.loads(json.dumps(good)); f["conformance_manifest"]["pass"] = n_agree - 1
    f["conformance_manifest"]["fail"] = len(ids) - n_agree + 1
    fixtures["N8"] = (f, ids, n_agree, ids)

    clean = check(good, ids, ids, n_agree)
    tripped, missed, detail = set(), [], []
    for rid, (rec, cids, agree, sid) in fixtures.items():
        probs = check(rec, cids, sid, agree)
        seen = {p[0] for p in probs}
        if rid in seen:
            tripped.add(rid)
        else:
            missed.append(rid)
        detail.append("%s->%s" % (rid, ",".join(sorted(seen)) or "none"))
    ok = not clean and not missed
    print("COMPLETENESS SELFTEST %s requirements=%d tripped=%d clean=%d"
          % ("OK" if ok else "FAIL", len(fixtures), len(tripped), len(clean)))
    print("  fixture map: " + "  ".join(detail))
    for rid in missed:
        print("  - requirement %s has no fixture that trips it: an untested claim" % rid)
    return 0 if ok else 1


def print_map():
    doc = load(REQMAP)
    declared = doc["requirements"]
    missing = [r["id"] for r in declared if r["id"] not in REQS]
    stale = [k for k in REQS if k not in {r["id"] for r in declared}]
    for r in declared:
        print("%s  %-26s %s  <- %s" % (r["id"], r["predicate"], r["statement"][:54],
                                       r["sources"]))
    print("REQMAP %s declared=%d implemented=%d missing=%s stale=%s"
          % ("OK" if not missing and not stale else "FAIL", len(declared),
             len(REQS), missing, stale))
    return 0 if not missing and not stale else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--map", action="store_true")
    a = ap.parse_args()
    if a.map:
        return print_map()
    if a.selftest:
        return selftest()

    ids, suite_ids, n_agree, rows = corpus_ctx()
    rec = load(RECEIPT)
    problems = check(rec, ids, suite_ids, n_agree)
    if problems:
        print("COMPLETENESS FAIL attempted=%r cases=%d"
              % (rec["conformance_manifest"].get("attempted"), len(ids)))
        for rid, msg in problems:
            print("  - %s: %s" % (rid, msg))
        return 1
    man = rec["conformance_manifest"]
    print("COMPLETENESS OK attempted=%d pass=%d fail=%d skipped=%d corpus=%d rows=%d "
          "requirements=%d"
          % (man["attempted"], man["pass"], man["fail"], man["skipped"], len(ids),
             len(rows), len(REQS)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
