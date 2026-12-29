#!/usr/bin/env python3
"""Build every examples/*.c, crash it under GDB + whydbg, check the verdict.

Each example declares the expected verdict in its first line:  // expect: <kind>
(the `why trace` verdict), and optionally `// instant: <kind>` for `why explain`.
WHYDBG_MODE=trace checks `why trace`; the default checks the instant `why explain`.
Run inside the Linux dev container (see scripts/check-examples.sh).

Other glibc versions, as a CTF challenge ships them (no debug symbols):
WHYDBG_GLIBC=build/glibc/2.27 WHYDBG_BINDIR=build/old/2.27 runs binaries built
on that system against that libc (patchelf sets the loader and rpath).
"""

import glob
import json
import os
import platform
import re
import subprocess
import sys
import time

# `explain`: the instant verdict from the stopped process; `trace`: re-run and track
MODE = os.environ.get("WHYDBG_MODE", "explain")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.path.join(ROOT, "build")
GLIBC = os.environ.get("WHYDBG_GLIBC")
BINDIR = os.environ.get("WHYDBG_BINDIR")
STRIP = os.environ.get("WHYDBG_STRIP")  # strip -s the binary first (no symbols, no debug info)
ASAN = os.environ.get("WHYDBG_ASAN")  # build with -fsanitize=address; `// asan: <kind>` overrides



def run(src: str) -> dict:
    exe = os.path.join(BUILD, os.path.splitext(os.path.basename(src))[0])
    cc = "gcc" if src.endswith(".c") else "g++"
    with open(src) as fh:
        head = fh.read(400)
    m = re.search(r"//\s*cflags:\s*(.*)", head)
    extra = m.group(1).split() if m else []
    if BINDIR:
        import shutil
        exe = os.path.join(BUILD, "glibc-run", os.path.basename(exe))
        os.makedirs(os.path.dirname(exe), exist_ok=True)
        shutil.copy(os.path.join(BINDIR, os.path.basename(exe)), exe)
    else:
        subprocess.run([cc, "-g", "-O0", "-fno-omit-frame-pointer", "-w", "-o", exe, src,
                        "-lpthread", *extra, *(["-fsanitize=address"] if ASAN else [])], check=True)
    if STRIP:
        subprocess.run(["strip", "-s", exe], check=True)
    if GLIBC:
        lib = os.path.abspath(GLIBC)
        subprocess.run(["patchelf", "--set-interpreter", os.path.join(lib, "ld.so"),
                        "--force-rpath", "--set-rpath", lib, exe], check=True)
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
        # `// skip-arch: x86_64,aarch64`: skip on these architectures, for a
        # crash that cannot reproduce there (e.g. aarch64 does not trap an
        # integer divide-by-zero, so the program exits normally instead).
        sa = re.search(r"^//\s*skip-arch:\s*(\S+)", head, re.M)
        if sa and platform.machine() in sa.group(1).split(","):
            print(f"skip  {os.path.basename(src):<20} (arch {platform.machine()})")
            continue
        # `// instant: <kind>`: what memory alone can say, when it is less
        # than the traced verdict (the freed block was already reused)
        inst = re.search(r"^//\s*instant:\s*(\S+)", head, re.M)
        if MODE == "explain" and inst:
            want = inst.group(1)
        asan = re.search(r"^//\s*asan:\s*(\S+)", head, re.M)
        if ASAN:
            want = asan.group(1) if asan else m.group(1)
        # `// glibc-2.23: <kind>` (or `skip`): what an old glibc release does
        # differently. A `// glibc-2.27-aarch64:` form overrides it on one
        # architecture only, for bugs whose crash differs by allocator and ABI.
        if GLIBC:
            ver = os.path.basename(os.path.normpath(GLIBC))
            arch = platform.machine()
            g = (re.search(rf"^//\s*glibc-{re.escape(ver)}-{re.escape(arch)}:\s*(\S+)", head, re.M)
                 or re.search(rf"^//\s*glibc-{re.escape(ver)}:\s*(\S+)", head, re.M))
            if g and g.group(1) == "skip":
                print(f"skip  {os.path.basename(src):<20} (glibc {ver})")
                continue
            if g:
                want = g.group(1)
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
