#!/usr/bin/env python3
"""A CTF-style heap challenge, stripped, against a given glibc: does whydbg see
the tcache poisoning without symbols (`why`) and find the use-after-free
write that did it (`why trace`)?

Usage: check-ctf.py BINARY [GLIBC_DIR]
BINARY is examples/ctf/heapnote.c built and stripped (see scripts/check-glibc.sh);
GLIBC_DIR holds that release's ld.so and libc.so.6 (patchelf points the binary there).
"""

import json
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def why(exe: str, mode: str) -> dict:
    out = subprocess.run(
        ["gdb", "-q", "-nx", "-batch", "-ex", "set debuginfod enabled off",
         "-x", os.path.join(ROOT, "src/whydbg/gdbinit.py"),
         "-ex", f"run < {os.path.join(ROOT, 'examples/ctf/poison.txt')}",
         "-ex", f"why {mode} --json", exe],
        capture_output=True, text=True, timeout=600).stdout
    line = next((l for l in reversed(out.splitlines()) if l.startswith("{")), None)
    return json.loads(line) if line else {"verdict": {"kind": "error", "text": out[-800:]}}


def main() -> int:
    exe = os.path.join(ROOT, "build", "heapnote-run")
    shutil.copy(sys.argv[1], exe)
    if len(sys.argv) > 2:
        lib = os.path.abspath(sys.argv[2])
        subprocess.run(["patchelf", "--set-interpreter", os.path.join(lib, "ld.so"),
                        "--force-rpath", "--set-rpath", lib, exe], check=True)
    ok = True
    for mode, want, words in (("explain", "memory-corruption", "tcache"),
                              ("trace", "use-after-free", "tcache poisoning")):
        v = why(exe, mode)["verdict"]
        good = v["kind"] == want and words in v["text"]
        ok &= good
        print(f"{'PASS' if good else 'FAIL'}  why {mode:<8} want={want:<18} got={v['kind']}")
        print(f"      {v['text'][:300]}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
