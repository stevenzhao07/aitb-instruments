#!/usr/bin/env python3
"""Claim lint: refuse our own text when it claims more than the evidence grants.

The competactor set has a profile-registry gate that rejects overclaiming at
registration time. We have the same disease and a later detector: our reports
are written by the same people who run the gates, so the sentence "independently
reproduced" survives long after the gate says LOCAL_CONFORMANT.

Rules checked, per markdown file:
  1. banned superlatives that cannot be earned by any evidence we hold
     (断崖式/碾压/全面领先/完全超越) -- VPB has no stage for them;
  2. a claim of independent reproduction made without a co-located statement of
     the stage actually reached (LOCAL_CONFORMANT) or an explicit denial;
  3. "N/N" agreement numbers written without naming the measure
     (极性 / verdict / 理由), because 60/60 polarity is not 60/60 verdict;
  4. "外人实测"/"third-party tested" without naming who, since our own runs are
     not third-party runs.

    python tools/claim_lint.py [path ...]
Exit 0 when clean, 1 when a violation is found, 2 when a file cannot be read.
"""
import pathlib, re, sys

BENCH = pathlib.Path(r"D:/Workbuddy/00-总控台/bench")
DEFAULT = [pathlib.Path(r"C:/Users/SZYL/Doubao/chats/2026-11-30/new-chat-5")]

BANNED = ["断崖式", "碾压", "全面领先", "完全超越", "绝对领先"]
INDEP = ["独立复现", "independently reproduced"]
STAGE_MARK = ["LOCAL_CONFORMANT", "不是独立复现", "未达", "not claimed", "不得声明"]
MEASURE = ["极性", "verdict", "判定", "理由", "reason", "口径", "首因", "first failing"]
THIRD = ["外人实测", "第三方实测"]
NULLIFY = ["不是外人", "不得记为", "只记为", "自跑", "same-producer", "同作者",
           "读成", "不等于", "只能算", "不存在", "不具备", "未发生", "not reached"]
REFUTE = ["不成立", "否决", "宣称", "撤回", "被否", "不支持", "never"]


def paragraphs(text):
    """Yield (block, context). Table blocks inherit the preceding paragraph as
    context: a measure named in the sentence that introduces a table governs the
    rows below it."""
    last = ""
    for block in re.split(r"\n\s*\n", text):
        ctx = block if "|" not in block else (last + "\n" + block)
        if "|" not in block:
            last = block
        yield block, ctx


def lint(path):
    try:
        text = path.read_text(encoding="utf-8")
    except Exception as e:
        return [f"{path.name}: unreadable ({e})"], 2
    bad = []
    for p, ctx in paragraphs(text):
        low = p.lower()
        for w in BANNED:
            # A superlative may be quoted in order to retract it; retraction
            # vocabulary in the same paragraph is the evidence of that.
            if w in p and not any(r in p for r in REFUTE):
                bad.append(f"{path.name}: banned superlative '{w}'")
        if any(w in p for w in INDEP):
            if not any(m in p for m in STAGE_MARK) and not any(n in p for n in NULLIFY):
                bad.append(f"{path.name}: independent-reproduction claim without the stage reached")
        if any(w in p for w in THIRD):
            if not any(n in p for n in NULLIFY):
                bad.append(f"{path.name}: third-party claim without naming the party or denying it")
        # Skip version-style pairs such as draft-x-05/06 or v0.31.2/57.
        for m in re.finditer(r"(?<![-\w])[0-9]{2}/[0-9]{2}", ctx):
            if not any(k in ctx for k in MEASURE):
                bad.append(f"{path.name}: bare agreement '{m.group(0)}' with no measure named")
    return bad, 0


def selftest():
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        t = pathlib.Path(d)
        dirty = t / "dirty.md"
        dirty.write_text("我方已独立复现，58/58，断崖式领先。\n\n外人实测通过。\n", encoding="utf-8")
        clean = t / "clean.md"
        clean.write_text("我方处于 LOCAL_CONFORMANT，不是独立复现；拒判极性 60/60，判定全等 59/60。\n",
                         encoding="utf-8")
        bad1, _ = lint(dirty)
        bad2, _ = lint(clean)
    ok = len(bad1) >= 4 and not bad2
    print(("CLAIM-LINT SELFTEST OK" if ok else "CLAIM-LINT SELFTEST FAIL")
          + f" dirty={len(bad1)} clean={len(bad2)}")
    return 0 if ok else 1


def main(argv):
    targets = [pathlib.Path(a) for a in argv[1:]] or DEFAULT
    files = []
    for t in targets:
        files.extend(sorted(t.glob("*.md")) if t.is_dir() else [t])
    issues, rc = [], 0
    for f in files:
        b, r = lint(f)
        issues.extend(b)
        rc = max(rc, r)
    if issues:
        print("CLAIM-LINT FAIL files=%d issues=%d" % (len(files), len(issues)))
        for i in issues[:20]:
            print("  - " + i)
        return 1
    print(f"CLAIM-LINT OK files={len(files)} issues=0")
    return rc


if __name__ == "__main__":
    sys.exit(selftest() if "--selftest" in sys.argv else main(sys.argv))
