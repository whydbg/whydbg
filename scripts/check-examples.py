#!/usr/bin/env python3
"""Build every examples/*.c, crash it under GDB + whydbg, check the verdict.

Each example declares the expected verdict in its first line:  // expect: <kind>
(the `why trace` verdict), and optionally `// instant: <kind>` for `why explain`.
WHYDBG_MODE=trace checks `why trace`; the default checks the instant `why explain`.
Run inside the Linux dev container (see scripts/check-examples.sh).
"""

import glob
import json
import os
import re
import subprocess
import sys
import time

# `explain`: the instant verdict from the stopped process; `trace`: re-run and track
MODE = os.environ.get("WHYDBG_MODE", "explain")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.path.join(ROOT, "build")



def run(src: str) -> dict:
    exe = os.path.join(BUILD, os.path.splitext(os.path.basename(src))[0])
    cc = "gcc" if src.endswith(".c") else "g++"
    with open(src) as fh:
        head = fh.read(400)
    m = re.search(r"//\s*cflags:\s*(.*)", head)
    extra = m.group(1).split() if m else []
    subprocess.run([cc, "-g", "-O0", "-fno-omit-frame-pointer", "-w", "-o", exe, src,
                    "-lpthread", *extra], check=True)
    t0 = time.time()
    try:
        out = subprocess.run(
            ["gdb", "-q", "-nx", "-batch",
             "-ex", "set debuginfod enabled off",
             "-x", os.path.join(ROOT, "src/whydbg/gdbinit.py"),
             "-ex", "run", "-ex", f"why {MODE} --json", exe],
            capture_output=True, text=True, timeout=300,
        ).stdout
    except subprocess.TimeoutExpired:
        return {"error": "timeout", "seconds": time.time() - t0}
    line = next((l for l in reversed(out.splitlines()) if l.startswith("{")), None)
    if line is None:
        return {"error": out[-2000:], "seconds": time.time() - t0}
    r = json.loads(line)
    r["seconds"] = time.time() - t0
    return r


def main() -> int:
    os.makedirs(BUILD, exist_ok=True)
    failed = 0
    passed = total = 0
    srcs = sorted(glob.glob(os.path.join(ROOT, "examples", "*.c")) +
                  glob.glob(os.path.join(ROOT, "examples", "*.cpp")))
    only = sys.argv[1:]
    for src in srcs:
        if only and not any(o in src for o in only):
            continue
        with open(src) as fh:
            head = fh.read(400)
        m = re.match(r"//\s*expect:\s*(\S+)", head)
        if not m:
            continue
        want = m.group(1)
        # `// instant: <kind>`: what memory alone can say, when it is less
        # than the traced verdict (the freed block was already reused)
        inst = re.search(r"^//\s*instant:\s*(\S+)", head, re.M)
        if MODE == "explain" and inst:
            want = inst.group(1)
        r = run(src)
        got = (r.get("verdict") or {}).get("kind", "error")
        ok = got == want
        failed += not ok
        total += 1
        passed += ok
        print(f"{'PASS' if ok else 'FAIL'}  {os.path.basename(src):<20} want={want:<16} got={got:<16} {r['seconds']:.1f}s")
        print(f"      {(r.get('verdict') or {}).get('text') or r.get('error')}")
    print(f"\n{passed}/{total} verdicts correct")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
