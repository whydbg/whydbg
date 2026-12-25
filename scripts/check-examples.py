#!/usr/bin/env python3
"""Build every examples/*.c, crash it under GDB + whydbg, check the verdict.

Each example declares the expected verdict in its first line:  // expect: <kind>
Run inside the Linux dev container (see scripts/check-examples.sh).
"""

import glob
import json
import os
import re
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.path.join(ROOT, "build")


X86 = os.environ.get("WHYDBG_X86") == "1"  # cross-build for x86-64, run under qemu-user


def run(src: str) -> dict:
    exe = os.path.join(BUILD, os.path.splitext(os.path.basename(src))[0] + ("-x86" if X86 else ""))
    cc = "gcc" if src.endswith(".c") else "g++"
    if X86:
        cc = "x86_64-linux-gnu-" + cc
    subprocess.run([cc, "-g", "-O0", "-fno-omit-frame-pointer", "-w", "-o", exe, src,
                    "-lpthread"], check=True)
    t0 = time.time()
    try:
        out = subprocess.run(
            ["gdb-multiarch" if X86 else "gdb", "-q", "-nx", "-batch",
             "-ex", "set debuginfod enabled off",
             "-x", os.path.join(ROOT, "src/whydbg/gdbinit.py"),
             "-ex", "why run", "-ex", "why explain --json", exe],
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
            m = re.match(r"//\s*expect:\s*(\S+)", fh.readline())
        if not m:
            continue
        want = m.group(1)
        r = run(src)
        got = (r.get("verdict") or {}).get("kind", "error")
        ok = got == want
        failed += not ok
        total += 1
        passed += ok
        print(f"{'PASS' if ok else 'FAIL'}  {os.path.basename(src):<20} want={want:<16} got={got:<16} {r['seconds']:.1f}s")
        print(f"      {(r.get('verdict') or {}).get('text') or r.get('error')}")
    print(f"\n{passed}/{total} verdicts correct" + (" (x86-64 under qemu-user)" if X86 else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
