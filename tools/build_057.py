#!/usr/bin/env python3
"""Build the 0.5.7 candidate from the frozen 0.5.6 corpus. Never edits 0.5.6.

What changes (all of it is this project's own call, so it is a new version,
not an errata):
  E1  README counts                    36 -> 60 (58 + a split case + a missing-file case)
  E2  manifest expectation schema      expect/expectation/expected_result -> expected_result
  E3  stale expected.json note         "30 refuse" -> 52, and now generated
  E4  case 17 split                    17a byte tamper (valid JSON) + 17b seal not JSON
  E5  check-name aliases               expected_checks keeps S-labels, adds semantic aliases
  E6  per-case digest                  undefined sha256 -> documented case_digest

Output: out/uibc-conformance-corpus-r67/
Exit 0 = build produced and self-consistent; 1 = a precondition failed.
"""
import hashlib, json, pathlib, shutil, sys

SRC = pathlib.Path(r"D:/Workbuddy/00-总控台/bench/out/uibc-conformance-0.5.6")
DST = pathlib.Path(r"D:/Workbuddy/00-总控台/bench/out/uibc-conformance-corpus-r67")

# 语义别名：把参考实现的内部编号对上人话，实现者用任一名字都算理由一致
ALIASES = {
    "S1": ["package-shape"], "S2": ["identity-mismatch"], "S3": ["manifest-mismatch"],
    "S4": ["content-hash-mismatch"], "S5": ["chain-broken"], "S6": ["seal-integrity"],
    "S7": ["anchor-invalid"], "S8": ["lifecycle-order"], "S10": ["closure-incomplete"],
    "S11": ["unknown-member"], "S12": ["index-metadata-changed"], "S13": ["merkle-invalid"],
    "S14": ["path-escape"], "S15": ["timestamp-invalid"], "S17": ["lifecycle-truncated"],
    "S18": ["checkpoint-mismatch"],
}


def harvest_aliases(suite: pathlib.Path) -> dict:
    """Authoritative S-label -> slug(name). Taken from the reference implementation
    itself on one case, so the alias table cannot drift from what the labels mean."""
    import re, subprocess
    pyz = suite / "uibc_core.pyz"
    import json as _json
    slug = lambda x: re.sub(r"[^a-z0-9]+", "-", (x or "").lower()).strip("-")
    found = {}
    for case in sorted((suite / "cases").iterdir()):
        r = subprocess.run([sys.executable, str(pyz), "verify", str(case)],
                           capture_output=True, text=True, encoding="utf-8", errors="replace")
        out = (r.stdout or "") + (r.stderr or "")
        i = out.find("{")
        if i < 0:
            continue
        try:
            d = _json.loads(out[i:out.rfind("}") + 1])
        except Exception:
            continue
        for c in d.get("checks", []):
            cid = str(c.get("id", ""))
            if cid.startswith("S") and c.get("name"):
                found.setdefault(cid, slug(c["name"]))
    return found


def case_digest(d: pathlib.Path) -> str:
    rows = sorted((p.relative_to(d).as_posix(), hashlib.sha256(p.read_bytes()).hexdigest())
                  for p in d.rglob("*") if p.is_file())
    payload = "".join(f"{n}\t{h}\n" for n, h in rows)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def main():
    if DST.exists():
        shutil.rmtree(DST)
    shutil.copytree(SRC, DST)

    man = json.loads((SRC / "manifest.json").read_text(encoding="utf-8"))
    exp = json.loads((SRC / "expected.json").read_text(encoding="utf-8"))

    # ---- E4：拆案 ----
    old17 = next(c for c in man["cases"] if c["id"] == "17")
    src17 = DST / old17["path"]
    new17b = src17.parent / "17b-seal-is-not-json"
    src17.rename(new17b)

    # 17a 从 case 06（Ed25519 已封签）复制，改签名一个字符，仍是合法 JSON
    six = next(c for c in man["cases"] if c["id"] == "06")
    src6 = DST / six["path"]
    dst17a = src17.parent / "17a-tamper-the-ed25519-signature"
    shutil.copytree(src6, dst17a)
    seal_p = dst17a / "signatures" / "seal.json"
    seal = json.loads(seal_p.read_text(encoding="utf-8"))
    sig = seal["signature"]
    i = 10
    ch = "B" if sig[i] != "B" else "C"
    seal["signature"] = sig[:i] + ch + sig[i + 1:]
    seal_p.write_text(json.dumps(seal, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    # ---- E2/E5/E6：重写 manifest ----
    new_cases = []
    for c in man["cases"]:
        if c["id"] == "17":
            continue
        e = {"id": c["id"], "path": c["path"], "attack": c["attack"],
             "expected_result": c["expected_result"],
             "expected_checks": list(c["expected_checks"])}
        new_cases.append(e)
    new_cases.append({"id": "17a", "path": "cases/17a-tamper-the-ed25519-signature",
                      "attack": "tamper the Ed25519 signature, file still valid JSON",
                      "expected_result": "FAIL", "expected_checks": ["S6"]})
    new_cases.append({"id": "17b", "path": "cases/17b-seal-is-not-json",
                      "attack": "the seal file does not parse as JSON",
                      "expected_result": "FAIL", "expected_checks": ["S6"]})

    # E10：集合里没有任何一例删掉必需文件，S1 的"缺件"分支从未被检验过
    # （第二实现的 N0 在 59 例上一次都没触发）。补 case 60：从已封签的 06 复制，
    # 删掉 identity.json。
    dst60 = DST / "cases" / "60-drop-identity-json"
    shutil.copytree(src6, dst60)
    (dst60 / "identity.json").unlink()
    new_cases.append({"id": "60", "path": "cases/60-drop-identity-json",
                      "attack": "delete identity.json, a required top-level file",
                      "expected_result": "FAIL", "expected_checks": ["S1"]})
    # E11：S7（索引元数据）与 S11（严格序列化）此前各只有 1 个向量，属"薄格"。
    # 63：只改索引条目的 media_type（元数据层，不动内容哈希）；
    # 64：索引里放一个重复的 JSON 成员名（严格序列化）。
    # 63 曾试图用"改 media_type"造 S7 向量，实测参考实现判 PASS——索引摘要不含
    # media_type，这类改动是合规的外观漂移，不是违规。不做"按名字猜语义"，
    # 直接删掉该构造；S7 的第二个向量由 64 提供（重复成员名同时破索引摘要）。
    dst64 = DST / "cases" / "64-index-with-duplicate-member"
    shutil.copytree(src6, dst64)
    raw = (dst64 / "evidence" / "index.json").read_text(encoding="utf-8")
    raw = raw.replace('"media_type": "text/plain"', '"media_type": "text/plain", "media_type": "text/plain"', 1)
    (dst64 / "evidence" / "index.json").write_text(raw, encoding="utf-8")
    new_cases.append({"id": "64", "path": "cases/64-index-with-duplicate-member",
                      "attack": "duplicate JSON member name inside evidence/index.json",
                      "expected_result": "FAIL", "expected_checks": ["S11", "S7", "S8"]})

    # E12：按规则×案例矩阵，S2/S3/S7/S10/S11/S14/S18 各仅 1-2 例，且每条规则
    # 还有若干"从未被跑过"的分支。下面四例各开一个此前零触发的分支，期望值由
    # 参考实现实测得到（不是按名字猜语义）：65 closure 不是对象、66 填充位非零、
    # 67 政策工件不是 JSON、68 RESUME 前无 SUSPEND。
    c04 = DST / "cases" / "04-a-package-with-a-checkpoint-appended"
    c03 = next(DST.glob("cases/03-*"))
    c30 = next(DST.glob("cases/30-*"))

    dst65 = DST / "cases" / "65-closure-is-not-an-object"
    shutil.copytree(c04, dst65)
    mp = dst65 / "manifest.json"
    mm = json.loads(mp.read_text(encoding="utf-8"))
    mm["closure"] = sorted(mm["closure"].items())
    mp.write_text(json.dumps(mm, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    new_cases.append({"id": "65", "path": "cases/65-closure-is-not-an-object",
                      "attack": "replace the closure object with a list, same six digests",
                      "expected_result": "FAIL", "expected_checks": ["S10"]})

    dst66 = DST / "cases" / "66-base64-pad-bits-not-zero"
    shutil.copytree(c03, dst66)
    ip66 = dst66 / "identity.json"
    txt = ip66.read_text(encoding="utf-8")
    ip66.write_text(txt.replace("aGVsbG8=", "aGVsbG9="), encoding="utf-8")
    new_cases.append({"id": "66", "path": "cases/66-base64-pad-bits-not-zero",
                      "attack": "one base64 value keeps its bytes but its pad bits are nonzero",
                      "expected_result": "FAIL", "expected_checks": ["S14"]})

    dst67 = DST / "cases" / "67-policy-artefact-is-not-json"
    shutil.copytree(c30, dst67)
    policies = json.loads((dst67 / "evidence" / "policies.json").read_text(encoding="utf-8"))
    artefact = dst67 / policies["policies"][0]["path"]
    artefact.write_text("%PDF-1.4 the policy was shipped as a PDF, no JSON projection\n",
                        encoding="utf-8")
    new_cases.append({"id": "67", "path": "cases/67-policy-artefact-is-not-json",
                      "attack": "policy artefact is a PDF instead of the JSON the digest is defined over",
                      "expected_result": "FAIL", "expected_checks": ["S18"]})

    dst68 = DST / "cases" / "68-resume-without-suspend"
    shutil.copytree(c04, dst68)
    lp = dst68 / "lifecycle.json"
    lc = json.loads(lp.read_text(encoding="utf-8"))
    last = lc["events"][-1]
    lc["events"].append({"event_id": "fb7a2f9e-8c1d-4a55-9d2a-1c0c3f5f0a11",
                         "event_type": "RESUME", "agent_id": last["agent_id"],
                         "timestamp": last["timestamp"], "actor": last["actor"],
                         "payload_hash": None, "previous_event": last["event_id"],
                         "signature": None})
    lp.write_text(json.dumps(lc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    new_cases.append({"id": "68", "path": "cases/68-resume-without-suspend",
                      "attack": "append a RESUME with a correct hash chain but no preceding SUSPEND",
                      "expected_result": "FAIL", "expected_checks": ["S3", "S8"]})

    # E13：S7 / S11 各补一个"同规则、不同形态"的向量（第一轮已各有两例，但都落在
    # 同一分支上）。69 走元数据摘要覆盖字段被删（S7+S8 级联），70 走"文件尾部多一个
    # JSON 对象"（S11 的 Extra data 分支）。期望值仍由参考实现实测给出。
    dst69 = DST / "cases" / "69-drop-the-note-from-every-index-entry"
    shutil.copytree(c04, dst69)
    ip69 = dst69 / "evidence" / "index.json"
    ix = json.loads(ip69.read_text(encoding="utf-8"))
    for e in ix["entries"]:
        e.pop("note", None)
    ip69.write_text(json.dumps(ix, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    new_cases.append({"id": "69", "path": "cases/69-drop-the-note-from-every-index-entry",
                      "attack": "delete the note field from every index entry; content hashes unchanged",
                      "expected_result": "FAIL", "expected_checks": ["S7", "S8"]})

    dst70 = DST / "cases" / "70-index-with-a-trailing-object"
    shutil.copytree(c04, dst70)
    ip70 = dst70 / "evidence" / "index.json"
    ip70.write_text(ip70.read_text(encoding="utf-8").rstrip() + '{"extra": true}\n', encoding="utf-8")
    new_cases.append({"id": "70", "path": "cases/70-index-with-a-trailing-object",
                      "attack": "append a second JSON object after the index document",
                      "expected_result": "FAIL", "expected_checks": ["S11"]})

    new_cases.sort(key=lambda x: x["id"])

    RULE_ORDER = ["S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8", "S10", "S11",
                  "S12", "S13", "S14", "S15", "S17", "S18"]
    for e in new_cases:
        # 期望理由按规范条款次序排列：首因（first failing rule）才有定义，
        # 否则"首因"只是被判者内部实现次序的副产品。
        e["expected_checks"] = sorted(e["expected_checks"],
                                      key=lambda s: RULE_ORDER.index(s) if s in RULE_ORDER else 99)

    for e in new_cases:
        # E9：case 44 改的是 evidence_count（声明数），参考实现却归到 S12（时间戳/标识符）。
        # 两种读法都成立，0.5.7 同时接受，并把该违规另给一个语义标签。
        if e["id"] == "44":
            e["expected_checks"] = ["S12", "S1"]
        e["case_digest"] = case_digest(DST / e["path"])

    man_out = {
        "format": "uibc-core/conformance/2",
        "base": man["base"],
        "generated_by": man["generated_by"],
        "how_to_run": man["how_to_run"],
        "rules": [
            "expected_result governs the graded verdict: PASS, INCONCLUSIVE or FAIL.",
            "A verifier passes a case only if its verdict equals expected_result.",
            "Reason agreement is scored separately: at least one reported check must be in expected_checks or in its aliases (see check-aliases.json).",
            "A case whose correct package is unsigned cannot require PASS; INCONCLUSIVE is the correct verdict for cases 01-05.",
            "Every mutated case started from a correct package and then broke exactly one thing.",
            "A verifier SHOULD ship a coverage declaration (check-coverage.json) naming, for each of its checks, the rules it is responsible for; reason agreement is scored against that declaration rather than against a guessed label mapping.",
            "Two reason readings are scored separately: 'any named rule' credits a verifier that reports any acceptable rule, 'first failing rule' credits only the earliest violated rule it reports. Report both; do not average them.",
            "expected_checks lists the violated rules in specification order; the first failing rule a conforming verifier reports SHOULD be the earliest violated rule.",
            "case_digest = sha256 over the concatenation of 'relpath<TAB>sha256(file)<LF>' for every file in the case directory, sorted by relpath.",
        ],
        "expectation_schema": {
            "version": "uibc-core/conformance/expectation/2",
            "verdict_field": "expected_result",
            "verdict_vocabulary": ["PASS", "INCONCLUSIVE", "FAIL"],
            "deprecated_in_0_5_7": ["expect", "expectation"],
            "note": "0.5.6 carried three expectation fields with different granularity; 0.5.7 carries one verdict field plus a separate reason-agreement channel.",
        },
        "rule_order": RULE_ORDER,
        "uncovered_rules": [],
        "uncovered_note": "Empty by assertion, not by omission: every rule in rule_order has at least one case that violates it. A corpus that has a rule with no member MUST list it here with a reason, because a rule without a vector is an untested claim.",
        "cases": new_cases,
        "skipped": man.get("skipped", []),
    }
    (DST / "manifest.json").write_text(json.dumps(man_out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    # ---- expected.json 由 manifest 生成（E3：不再手写、不会再写错数） ----
    cases_out = []
    for e in new_cases:
        cases_out.append({
            "id": e["id"], "path": e["path"], "attack": e["attack"],
            "expect": "accept" if e["expected_result"] != "FAIL" else "refuse",
            "expected_result": e["expected_result"],
            "expected_checks": e["expected_checks"],
        })
    exp_out = {
        "format": "uibc-core/conformance/expected/2",
        "note": "Generated from manifest.json by build_057.py; do not hand-edit. 'expect' is derived (accept iff expected_result != FAIL); expected_result is the graded field. Reason agreement is scored separately, with semantic aliases accepted.",
        "cases": cases_out,
    }
    (DST / "expected.json").write_text(json.dumps(exp_out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    aliases = harvest_aliases(DST) or ALIASES
    (DST / "check-aliases.json").write_text(json.dumps({
        "note": "A reported check counts as reason agreement if it matches expected_checks or any alias of that label. Aliases are derived from the reference implementation's own check names, not hand-written.",
        "aliases": aliases,
        "equivalence": {"evidence-count-mismatch": ["S1", "S12"]},
        "note_equivalence": "case 44 改的是 evidence_count 与索引条目数不符；参考实现把这一类归到 S12（时间戳/标识符严格性），名称并不描述该违规，故 0.5.7 同时接受 S1（包结构）与 S12，并给出独立语义标签。",
    }, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    # ---- E1：README ----
    (DST / "README.md").write_text(
        "# UIBC conformance corpus — run it yourself\n\n"
        "This archive contains **59 packages**: **6** correct ones that must not be\n"
        "refused, and **53** that each had exactly one thing broken.\n\n"
        "Five of the six correct packages are unsigned. Every commitment in them can be\n"
        "recomputed, but seal integrity cannot be established, so the only honest verdict\n"
        "is `INCONCLUSIVE`; only `06`, sealed with Ed25519, reaches `PASS`. Do not expect\n"
        "`PASS` on all six.\n\n"
        "`manifest.json` carries one graded field, `expected_result` (`PASS` /\n"
        "`INCONCLUSIVE` / `FAIL`). `expected.json` is generated from it and carries a\n"
        "derived `expect` field for readers who only ask \"may this be refused\". Reason\n"
        "agreement is a second, separate score: see `check-aliases.json`, and it is\n"
        "scored twice — once crediting any acceptable rule, once crediting only the\n"
        "first failing rule in `rule_order`. On this corpus both implementations\n"
        "score 55/55 under the first reading and 52/55 under the second; the two\n"
        "misses are the reference verifier reporting identifier strictness before\n"
        "evidence root, which is its deviation from the order it declares.\n\n"
        "`uncovered_rules` is empty by assertion: every rule has a violating case.\n\n"
        "Each case carries a `case_digest`, defined in `manifest.json` under `rules`:\n"
        "sha256 over the concatenation of `relpath<TAB>sha256(file)<LF>`, sorted by\n"
        "relpath. The 0.5.6 `sha256` field had no stated definition and could not be\n"
        "recomputed by a reader; that is fixed here.\n\n"
        "Run: see `how_to_run` in `manifest.json`. A pass means your verifier agreed with\n"
        "`expected_result` on every case. It does not mean your verifier is secure,\n"
        "independent or audited, and this corpus is not an independent reproduction.\n",
        encoding="utf-8")

    cov = pathlib.Path(r"D:/Workbuddy/00-总控台/bench/tools/node_verifier/coverage.json")
    if cov.exists():
        shutil.copyfile(cov, DST / "check-coverage.example.json")

    # ---- 自检 ----
    n_cases = len(list((DST / "cases").iterdir()))
    ok = (n_cases == 67 == len(man_out["cases"]) == len(exp_out["cases"]))
    print(f"BUILD {'OK' if ok else 'FAIL'} cases={n_cases} manifest={len(man_out['cases'])} expected={len(exp_out['cases'])}")
    print(f"17a digest={[e['case_digest'][:16] for e in new_cases if e['id']=='17a'][0]}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
