#!/usr/bin/env python3
"""Meta-check: a gate must not be able to pass itself by accident.

Every AITB check passes when its expected substring shows up in captured output.
If the expected substring also appears in the check's own command text, a
failure can pass: a Python traceback echoes the offending source line, and the
echo contains the promise. That is exactly how `build057.alias_coverage` read
PASS while its inline code had raised TypeError and printed nothing.

This tool refuses such presets, and refuses checks whose command has no positive
output at all (a bare `expect` on empty).

    python tools/check_preset_expect.py [preset ...]
"""
import json, pathlib, sys

PRESETS = pathlib.Path(r"D:/Workbuddy/00-总控台/bench/presets")


def selftest():
    """Prove the ruler reacts: a preset whose expect sits in its own command
    must be refused, and the clean presets must pass."""
    import tempfile
    good = main(["x", str(PRESETS / "uibc-conformance-057.json")])
    with tempfile.TemporaryDirectory() as d:
        bad_p = pathlib.Path(d) / "bad.json"
        bad_p.write_text(json.dumps({"checks": [{"id": "t", "type": "cmd",
                                "cmd": "python -c \"print('ALL-GREEN')\"", "expect": "ALL-GREEN"}]}),
                         encoding="utf-8")
        out = main(["x", str(bad_p)])
    ok = good == 0 and out == 1
    print(("PRESET-EXPECT SELFTEST OK" if ok else "PRESET-EXPECT SELFTEST FAIL") + f" clean={good} bad={out}")
    return 0 if ok else 1


def main(argv):
    files = [pathlib.Path(a) for a in argv[1:]] or sorted(PRESETS.glob("*.json"))
    bad, n = [], 0
    for f in files:
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
        except Exception as e:
            bad.append(f"{f.name}: unreadable ({e})")
            continue
        for c in d.get("checks", []):
            # expect only governs cmd checks; http/files/pyver use expect_status.
            if c.get("type") != "cmd":
                continue
            # A check that is *supposed* to fail, or is a declared negative
            # control, may legitimately carry its token in its own command.
            if c.get("expect_status") == "FAIL" or c.get("negative_control"):
                continue
            # Explicit opt-out, used only where the token must live in the command
            # itself (a self-test that proves the ruler reacts to a known print).
            if c.get("allow_self_token"):
                continue
            n += 1
            exp = c.get("expect", "")
            body = " ".join(str(c.get(k, "")) for k in ("cmd", "script", "shell", "run"))
            if not exp:
                bad.append(f"{f.name}/{c.get('id')}: empty expect")
            elif exp in body:
                bad.append(f"{f.name}/{c.get('id')}: expect literally inside its own command")
    if bad:
        print("PRESET-EXPECT FAIL " + " | ".join(bad))
        return 1
    print(f"PRESET-EXPECT OK checks={n} presets={len(files)} self-matching=0")
    return 0


if __name__ == "__main__":
    sys.exit(selftest() if "--selftest" in sys.argv else main(sys.argv))
