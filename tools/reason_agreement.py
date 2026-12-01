#!/usr/bin/env python3
"""Compute reason agreement, and derive the label mapping from data.

The corpus grades reasons by internal labels (S1..S18). A second
implementation uses its own labels (N0..N19). Nobody has ever checked
whether those two numbering systems describe the same rules -- this tool
does, without a hand-written table:

  1. run the reference implementation on every case, collect the failing
     S-labels and the human name it prints for each label;
  2. run the Node implementation, collect failing N-labels;
  3. build the co-occurrence matrix N x S over the refusal cases and map
     each N to the S it co-occurs with most;
  4. score reason agreement under two regimes:
        strict_056 : only the exact expected S-labels count (rules[0] of 0.5.6)
        alias_057  : expected labels plus their human-name aliases count

Output: out/derived/reason-agreement-<suite>.json, plus a printed table.
Exit 0 always (this is measurement, not a gate); the gate lives in AITB.
"""
import collections, json, pathlib, re, subprocess, sys

BENCH = pathlib.Path(r"D:/Workbuddy/00-总控台/bench")
SUITE = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else BENCH / "out" / "uibc-conformance-corpus-r67"
PYZ = SUITE / "uibc_core.pyz"
NODE = BENCH / "tools" / "node_verifier" / "verify.mjs"
DERIVED = BENCH / "out" / "derived"
JSON_START = re.compile(r"^\s*\{")
JSON_ALIASES = BENCH / "out" / "uibc-conformance-corpus-r67" / "check-aliases.json"


def load_equiv():
    try:
        d = json.loads(JSON_ALIASES.read_text(encoding="utf-8"))
        return d.get("equivalence", {}) or {}
    except Exception:
        return {}


EQUIV = load_equiv()
COVERAGE_FILE = BENCH / "tools" / "node_verifier" / "coverage.json"


def load_coverage():
    try:
        return json.loads(COVERAGE_FILE.read_text(encoding="utf-8")).get("coverage", {}) or {}
    except Exception:
        return {}


COVERAGE = load_coverage()   # 实现自报的覆盖集，优先于共现推断


def parse_json(out):
    i = out.find("{")
    while i != -1:
        try:
            return json.loads(out[i:out.rfind("}") + 1])
        except Exception:
            i = out.find("{", i + 1)
    return None


def ref_case(case_dir):
    r = subprocess.run([sys.executable, str(PYZ), "verify", str(case_dir)],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    d = parse_json((r.stdout or "") + (r.stderr or "")) or {}
    fails = {c.get("id") for c in d.get("checks", []) if c.get("result") == "FAIL"}
    names = {c.get("id"): c.get("name") for c in d.get("checks", []) if c.get("id")}
    return d.get("result"), fails, names


def node_case(case_dir):
    r = subprocess.run(["node", str(NODE), str(case_dir)],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    d = parse_json((r.stdout or "") + (r.stderr or "")) or {}
    fails = {c.get("id") for c in d.get("checks", []) if c.get("result") == "FAIL"}
    return d.get("result"), fails


NARROWED = set()


def main():
    man = json.loads((SUITE / "manifest.json").read_text(encoding="utf-8"))
    rows, label_names = [], {}
    co = collections.Counter()
    for c in man["cases"]:
        ref_res, ref_fails, names = ref_case(SUITE / c["path"])
        nod_res, nod_fails = node_case(SUITE / c["path"])
        label_names.update({k: v for k, v in names.items() if v})
        for n in nod_fails:
            for s in ref_fails:
                co[(n, s)] += 1
        rows.append({"id": c["id"], "want": c["expected_result"], "expect": c["expected_checks"],
                     "ref": {"result": ref_res, "fails": sorted(ref_fails)},
                     "node": {"result": nod_res, "fails": sorted(nod_fails)}})

    # N -> S 由共现决定，平手或零共现记为未定
    # 多对多：一个 N 可以覆盖多条规则（复合检查），一个 S 也可被多个 N 覆盖
    n2s, ambiguous = {}, []
    for n in sorted({n for r in rows for n in r["node"]["fails"]}):
        cands = {s: co[(n, s)] for s in {s for r in rows for s in r["ref"]["fails"]} if co[(n, s)]}
        if not cands:
            ambiguous.append((n, "no-cooccurrence")); continue
        best = max(cands.values())
        n2s[n] = sorted(s for s, v in cands.items() if v == best)
        if len(n2s[n]) > 1:
            ambiguous.append((n, "multi:" + ",".join(n2s[n])))

    # 权威别名：由参考实现自己的 name 派生（slug 化），不再手写猜测
    slug = lambda s: re.sub(r"[^a-z0-9]+", "-", (s or "").lower()).strip("-")
    alias_of = {s: slug(v) for s, v in label_names.items() if s.startswith("S")}

    def score(refusal_cases, regime, impl):
        hit = 0
        for r in refusal_cases:
            if r["want"] != "FAIL":
                continue
            fails = set(r[impl]["fails"])
            if impl == "node":
                # 复合检查声明覆盖多条规则时，若该案例里参考实现只报出其中一条，
                # 就用那一条：这是用证据收敛，不是按编号猜语义。
                declared = set()
                for f in fails:
                    decl = COVERAGE.get(f) or n2s.get(f, [])
                    if len(decl) > 1:
                        narrowed = [s for s in decl if s in r["ref"]["fails"]]
                        if len(narrowed) == 1:
                            decl = narrowed
                            NARROWED.add((f, narrowed[0]))
                    declared |= set(decl)
                fails = declared
            expect = set(r["expect"])
            if regime == "alias_057":
                expect |= {a for s in r["expect"] for a in [alias_of.get(s)] if a}
                # 等价组：同一违规的不同归类都算
                for tag, members in EQUIV.items():
                    if set(members) & expect:
                        expect |= set(members)
                    if tag in fails:
                        fails |= set(members)
            if fails & expect:
                hit += 1
        return hit, sum(1 for r in refusal_cases if r["want"] == "FAIL")

    refusal = rows
    table = {}
    for impl in ("ref", "node"):
        for regime in ("strict_056", "alias_057"):
            table[f"{impl}/{regime}"] = score(refusal, regime, impl)

    DERIVED.mkdir(parents=True, exist_ok=True)
    out = {"suite": str(SUITE), "n2s": n2s, "ambiguous": ambiguous,
           "alias_of": alias_of, "reason_agreement": table,
           "refused_cases": table["ref/strict_056"][1], "rows": rows,
           "composite_narrowed": sorted(f"{a}->{b}" for a, b in NARROWED)}
    (DERIVED / f"reason-agreement-{SUITE.name}.json").write_text(
        json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    print(f"拒绝案例 {table['ref/strict_056'][1]}")
    for k, v in table.items():
        print(f"  理由一致 {k:16} {v[0]}/{v[1]}")
    print(f"  N->S 映射 {len(n2s)} 条，未定 {len(ambiguous)}: {ambiguous}")
    print(f"  别名（由参考实现 name 派生）{len(alias_of)} 条: {alias_of}")
    r=table["ref/strict_056"]; n=table["node/strict_056"]
    print(f"  复合检查按证据收敛 {len(NARROWED)} 次: {sorted(NARROWED)}")
    print(f"REASON ref={r[0]}/{r[1]} node={n[0]}/{n[1]} refused={r[1]} n2s_undecided={len(ambiguous)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
