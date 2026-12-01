import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
bad=[]
for p in sorted(root.glob("cases/*/**/*.json")):
    try: json.loads(p.read_text(encoding="utf-8"))
    except Exception: bad.append(p)
tot = len(list(root.glob("cases/*/**/*.json")))
ids = sorted({b.parts[-3].split("-")[0] for b in bad})
print(f"非法JSON={len(bad)} 共{tot}个 案例={','.join(ids) if ids else '无'}")
