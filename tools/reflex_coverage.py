import json, pathlib, sys
bench = pathlib.Path(r"D:/Workbuddy/00-总控台/bench")
pres = bench/"presets"
gate=[]; negs={p.stem.replace("-negctl","") for p in pres.glob("*-negctl.json")}
for p in sorted(pres.glob("*.json")):
    d = json.loads(p.read_text(encoding="utf-8")) if p.stat().st_size else {}
    if d.get("profile") == "gate":
        inner = any(("negctl" in c.get("id","")) or c.get("expect_status")=="FAIL" for c in d.get("checks",[]))
        gate.append((p.stem, p.stem in negs, inner))
covered = [g for g in gate if g[1] or g[2]]
missing = [g[0] for g in gate if not (g[1] or g[2])]
print(f"门禁级预设={len(gate)} 已覆盖反照={len(covered)} 缺={','.join(missing) or '无'}")
sys.exit(1 if missing else 0)
