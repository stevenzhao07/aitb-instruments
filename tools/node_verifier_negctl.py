import pathlib, shutil, subprocess, sys, json
bench = pathlib.Path(r"D:/Workbuddy/00-总控台/bench")
corpus = bench/"out"/"uibc-conformance-0.5.6"
# 负控：把正确包复制出来、改坏一个证据字节，第二实现必须拒绝
dst = bench/"out"/"negctl-case01"
if dst.exists(): shutil.rmtree(dst)
shutil.copytree(corpus/"cases"/"01-the-shipped-package-untouched", dst)
f = dst/"evidence"/"files"/"action-log.txt"
f.write_bytes(f.read_bytes() + b"X")
r = subprocess.run(["node", str(bench/"tools"/"node_verifier"/"verify.mjs"), str(dst)],
                   capture_output=True, text=True)
out = r.stdout
res = json.loads(out)["result"]
why = [c["why"] for c in json.loads(out)["checks"] if c["result"] == "FAIL"]
print(f"NEGCTL 第二实现对被改坏包判定: {res}｜{why[0] if why else ''}")
sys.exit(0 if res == "FAIL" else 1)
