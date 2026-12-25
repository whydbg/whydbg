#!/usr/bin/env python3
"""Build examples/triage/recparse.c, make its crash corpus, run `whydbg triage`,
and check every input landed in the right group (run in the dev container)."""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
B = os.path.join(ROOT, "build", "triage")
os.makedirs(B, exist_ok=True)
exe, crashes = os.path.join(B, "recparse"), os.path.join(B, "crashes")
subprocess.run(["gcc", "-g", "-O0", "-fno-omit-frame-pointer", "-w", "-o", exe,
                os.path.join(ROOT, "examples/triage/recparse.c")], check=True)
subprocess.run([sys.executable, os.path.join(ROOT, "examples/triage/gen_crashes.py"), crashes],
               check=True, stdout=subprocess.DEVNULL)
expected = dict(l.split() for l in open(os.path.join(crashes, ".expected")))
out = subprocess.run([sys.executable, "-m", "whydbg.triage", "--json", exe, crashes],
                     capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src")))
data = json.loads(out.stdout)
ok = True
for g in data["groups"]:
    kinds = {expected[os.path.basename(i)] for i in g["inputs"]}
    pure = kinds == {g["kind"]}
    ok &= pure
    print(f"{'PASS' if pure else 'FAIL'}  {g['kind']:<16} {g['exploitability']:<11} {g['count']:>3} inputs  {sorted(kinds)}")
for f in data["failed"]:
    ok = False
    print(f"FAIL  {f['input']}: {f['error']}")
want = len(set(expected.values()))
ok &= len(data["groups"]) == want
print(f"\n{len(data['groups'])} groups (want {want}); {sum(g['count'] for g in data['groups'])}/{len(expected)} inputs grouped")
sys.exit(0 if ok else 1)
