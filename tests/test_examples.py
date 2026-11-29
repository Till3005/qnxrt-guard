import os, sys, subprocess
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def scan(target):
    r = subprocess.run([sys.executable, "-m", "qnxrt.cli", os.path.join(ROOT, "examples", target),
                        "--format", "json", "--fail-on", "none"], capture_output=True, text=True, cwd=ROOT)
    import json
    return {f["rule_id"] for f in json.loads(r.stdout)["findings"]}

def test_vulnerable_flags_core_rules():
    ids = scan("vulnerable-rt-app")
    for expect in ("QNX-PI-001", "QNX-ND-001", "QNX-ND-002", "QNX-IS-001", "QNX-IP-001", "QNX-TM-001", "QNX-IS-003"):
        assert expect in ids, f"missing {expect}: got {sorted(ids)}"

def test_fixed_is_clean():
    ids = scan("fixed-rt-app")
    bad = {i for i in ids if not i.startswith("QNX-BF")}
    assert not bad, f"fixed example should be clean, got {sorted(bad)}"

def test_buildfile_rules_fire():
    ids = scan("vulnerable-rt-app")
    assert "QNX-BF-001" in ids
