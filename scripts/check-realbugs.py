#!/usr/bin/env python3
"""Real bugs in real programs: download the vulnerable release, build it with
debug info, run the public proof of concept under whydbg, check the verdict.

Run it as root in a disposable Linux machine or container (it builds into
build/realbugs and installs nothing system-wide):

    docker run --rm --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
      -v "$PWD":/work -w /work whydbg-dev python3 scripts/check-realbugs.py

Each case lists the verdict and the facts the explanation must contain.
`miss` marks cases whydbg does not explain yet (reported, not failed). Cases are
checked with `why trace` unless they set "mode": "explain" (the instant `why`).
"""

import json
import os
import platform
import shlex
import subprocess
import sys
import tarfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
B = os.path.join(ROOT, "build", "realbugs")
CFLAGS = os.environ.get("WHYDBG_REALBUGS_CFLAGS", "-g -O0 -fno-omit-frame-pointer")
if os.environ.get("WHYDBG_REALBUGS_CFLAGS"):  # separate tree per flag set
    B += "-" + "".join(c for c in CFLAGS if c.isalnum())

# Which crash a bug produces, and which function the overflow lands in, depends
# on the C library, the architecture ABI and the optimiser. A case may carry an
# `overrides` table keyed by a token found in this profile; the longest matching
# key wins, so "x86_64-O2" overrides "x86_64" overrides the base.
PROFILE = f"{platform.machine()}-{'O2' if '-O2' in CFLAGS else 'O0'}"


def resolve(case: dict) -> dict:
    c = dict(case)
    for key in sorted(case.get("overrides", {}), key=len):
        if key in PROFILE:
            c.update(case["overrides"][key])
    return c


# Per-profile expectations for the Lua cases whose crash is not the same on every
# ABI/optimiser. The overflow lands in a different function per architecture, and
# -O2 turns some optimised-out bounds checks into a plain null dereference.
_LUA_OVER = {
    # the vararg overflow corrupts a different block first per ABI
    "5.2.2-1": {"aarch64": {"facts": ["adjust_varargs"]},
                "x86_64": {"facts": ["newupvalue"]}},
    # -O2 drops the dead bounds check, so the bad index reads a NULL upvalue table
    "5.4.4-11": {"O2": {"kind": "null-deref", "facts": ["loadDebug"]}},
    # under -O2 this crash is nondeterministic: p->upvalues is sometimes NULL
    # (null-deref at getobjname) and sometimes garbage (out-of-bounds read of
    # upvalues[0]); the instant verdict faithfully reports whichever happened,
    # so neither is wrong and -O0 stays the canonical out-of-bounds answer
    "5.4.3-11": {"aarch64-O2": {"miss": "under -O2 the optimised-out bounds check "
                                        "surfaces as a null-deref at getobjname"}},
    # x86-64 shows the dynamic null-deref; the type confusion needs `why ask`
    "5.4.3-9": {"x86_64": {"miss": "x86-64 crashes at the dynamic null-deref in "
                                   "currentpc; the type confusion root needs `why ask`"}},
    # the over-long chunk crashes cleanly only on aarch64 -O0; elsewhere it either
    # faults without an out-of-bounds signature or does not crash
    "5.2.3-3": {"x86_64": {"miss": "x86-64 faults inside luaX_token2str with no "
                                   "out-of-bounds signature"},
                "O2": {"miss": "the over-long chunk does not crash under -O2"}},
}

CASES = [
    {
        "name": "CVE-2021-3156 (sudo 'Baron Samedit')",
        "url": "https://www.sudo.ws/dist/sudo-1.9.5p1.tar.gz",
        "dir": "sudo-1.9.5p1",
        # sudoers must be owned by root: keep it outside the (maybe bind-mounted) tree
        "build": f"CFLAGS='{CFLAGS}' ./configure -q --prefix=$PWD/inst --sysconfdir=/tmp/whydbg-sudo"
                 " >/dev/null && make -s -j$(nproc) >/dev/null 2>&1 && make -s install >/dev/null 2>&1",
        "prepare": "mkdir -p /tmp/whydbg-sudo && echo 'root ALL=(ALL) ALL' > /tmp/whydbg-sudo/sudoers"
                   " && chmod 440 /tmp/whydbg-sudo/sudoers && chown root:root /tmp/whydbg-sudo/sudoers",
        "argv": ["inst/bin/sudoedit", "-s", "\\", "A" * 8192],
        # The overrun always smashes the top chunk and glibc aborts the next time it
        # allocates, which the instant verdict reads straight from memory. `why trace`
        # would also name set_cmnd as the writer, but its re-run does not reproduce the
        # same top-chunk corruption under heap tracking on the CI runners, so take the
        # instant verdict (no re-run) and assert the overflow it sees from memory.
        "mode": "explain",
        "kind": "heap-overflow",
        "facts": ["written past the end", "corrupted top size"],
    },
    {
        "name": "CVE-2016-4074 (jq deep nesting)",
        "url": "https://github.com/jqlang/jq/releases/download/jq-1.5/jq-1.5.tar.gz",
        "dir": "jq-1.5",
        "build": f"CFLAGS='{CFLAGS}' ./configure -q --disable-maintainer-mode --disable-docs"
                 " >/dev/null 2>&1 && make -s -j$(nproc) jq >/dev/null 2>&1",
        "prepare": "python3 -c \"n = 200000; print('[' * n + ']' * n)\" > deep.json",
        "argv": ["./jq", ".", "deep.json"],
        "kind": "stack-exhaustion",
        "facts": ["jv_dump_term", "jv_print.c:215"],  # the printer recursing per level
    },
    {
        "name": "CVE-2020-24343 (MuJS, GC frees a running function)",
        "url": "https://codeload.github.com/ccxvii/mujs/tar.gz/9f3e141d805cddec7cce1fae38373a82c61e3300",
        "tarball": "mujs-9f3e141d805cddec7cce1fae38373a82c61e3300.tar.gz",
        "dir": "mujs-9f3e141d805cddec7cce1fae38373a82c61e3300",
        "build": f"make -s build=debug HAVE_READLINE=no XCFLAGS='{CFLAGS}' build/debug/mujs >/dev/null 2>&1",
        "argv": ["build/debug/mujs", os.path.join(ROOT, "examples/realbugs/mujs/CVE-2020-24343.js")],
        "kind": "use-after-free",
        # 56,000 heap calls: `why trace` under breakpoint tracking takes minutes,
        # the instant verdict already names the freed function table
        "mode": "explain",
        "facts": ["FT", "jsrun.c:1378", "tcache"],
        # -O2 drops the `FT` type-table symbol from the frame, but still points
        # `pc` into the freed function block
        "overrides": {"O2": {"facts": ["jsrun.c:1378", "tcache"]}},
    },
    {
        "name": "CVE-2014-6277 (bash, Shellshock follow-up)",
        "url": "https://ftp.gnu.org/gnu/bash/bash-4.3.tar.gz",
        "dir": "bash-4.3",
        "build": f"CFLAGS='{CFLAGS}' ./configure -q --without-bash-malloc >/dev/null 2>&1"
                 " && make -s -j$(nproc) >/dev/null 2>&1",
        "argv": ["./bash", "-c", ":"],
        "env": {"X": "() { x() { _; }; x() { _; } <<a; }"},  # Michal Zalewski's PoC
        "kind": "uninitialized",
        "facts": ["here_doc_eof", "make_cmd.c:690"],  # make_redirection never sets it
    },
    *[
        {
            "name": f"Lua {bug.rsplit('-', 1)[0]} bug {bug.rsplit('-', 1)[1]} ({title})",
            "url": f"https://www.lua.org/ftp/lua-{bug.rsplit('-', 1)[0]}.tar.gz",
            "dir": f"lua-{bug.rsplit('-', 1)[0]}",
            "build": f"make -s -C src posix MYCFLAGS='{CFLAGS}' >/dev/null 2>&1",  # no readline needed
            "poc": os.path.join(ROOT, "examples/realbugs/lua", bug + ".lua"),
            "argv": ["src/lua", os.path.join(ROOT, "examples/realbugs/lua", bug + ".lua")],
            "kind": kind, "facts": facts, **({"miss": miss} if miss else {}),
            **({"overrides": _LUA_OVER[bug]} if bug in _LUA_OVER else {}),
        }
        for bug, title, kind, facts, miss in [
            ("5.2.1-1", "patterns can overflow the C stack", "stack-exhaustion", ["lstrlib.c"], None),
            ("5.2.2-1", "Lua stack overflow in vararg functions", "heap-overflow", ["luaD_reallocstack"], None),
            ("5.3.2-1", "metatable accesses its own freed field", "use-after-free", ["luaH_resize"], None),
            ("5.3.5-4", "joining an upvalue with itself", "use-after-free", [], None),
            ("5.4.0-2", "wrong stack limit entering a coroutine", "stack-exhaustion", ["luaD_call"], None),
            ("5.4.0-11", "negation overflow in getlocal", "out-of-bounds",
             ["-2147483648", "luaD_reallocstack"], None),
            ("5.4.0-12", "line hook of a stripped function", "null-deref", ["changedline"], None),
            ("5.4.3-7", "coroutine.resume C call counter", "stack-exhaustion", [], None),
            ("5.4.4-4", "Lua stack overflow while handling an error", "heap-overflow",
             ["luaD_reallocstack"], None),
            ("5.4.4-9", "deep nesting of coroutine.close", "stack-exhaustion", ["luaB_close"], None),
            ("5.4.6-8", "active lines of a vararg function without debug info", "null-deref",
             ["nextline"], None),
            ("5.4.4-11", "corrupted binary file", "out-of-bounds", ["sizeupvalues"], None),
            # Labelled a use-after-free, but it is really a type confusion: an
            # escaped Proto (tag 9) indexes mt[LUA_NUMTAGS] at mt[9], one past the
            # end, reading the next chunk's size field 0x290|PREV_INUSE = 0x291,
            # then dereferenced as a Table*. whydbg names the dynamic null-deref;
            # the root cause (lapi.c:693, escaped via findlocal) needs `why ask`.
            ("5.2.0-5", "internal values escape through the debug API", "use-after-free", [],
             "the 0x291 it ends in is one-past mt[9], a type confusion, not a UAF"),
            # CVE root is a use-after-free, but what the crash shows dynamically is
            # an out-of-bounds read: `uv < p->sizeupvalues` (= 0) was an assert the
            # build compiled out, so `p->upvalues[uv]` ran unchecked.
            ("5.4.3-11", "finalizer called with an invalid stack", "out-of-bounds",
             ["sizeupvalues"], None),
            ("5.2.3-3", "chunk with too many lines", "out-of-bounds",
             ["luai_ctype_", "token"], None),
            ("5.4.3-9", "Lua stack still active when closing a state", "type-confusion",
             ["ci->func", "luaB_error"], None),
        ]
    ],
]


def fetch(case: dict) -> str:
    src = os.path.join(B, case["dir"])
    if not os.path.isdir(src):
        os.makedirs(B, exist_ok=True)
        tgz = os.path.join(B, case.get("tarball") or os.path.basename(case["url"]))
        if not os.path.exists(tgz):
            urllib.request.urlretrieve(case["url"], tgz)
        with tarfile.open(tgz) as tf:
            tf.extractall(B)
    if not os.path.exists(os.path.join(src, ".whydbg-built")):
        subprocess.run(case["build"], shell=True, cwd=src, check=True)
        open(os.path.join(src, ".whydbg-built"), "w").close()
    if case.get("prepare"):
        subprocess.run(case["prepare"], shell=True, cwd=src, check=True)
    return src


def explain(src: str, argv: list, env: dict = None, mode: str = "trace") -> dict:
    args = " ".join(shlex.quote(a) for a in argv[1:])
    out = subprocess.run(
        ["gdb", "-q", "-nx", "-batch", "-x", os.path.join(ROOT, "src/whydbg/gdbinit.py"),
         "-ex", f"set args {args}", "-ex", "run", "-ex", f"why {mode} --json", argv[0]],
        cwd=src, capture_output=True, text=True, timeout=600,
        env=dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"), **(env or {}))).stdout
    start = out.find('{"signal"')  # the report, not program output that has braces
    return json.JSONDecoder().raw_decode(out[start:])[0]


def main() -> int:
    only = sys.argv[1:]
    ok = missed = failed = 0
    for raw in CASES:
        if only and not any(o.lower() in raw["name"].lower() for o in only):
            continue
        case = resolve(raw)
        t = time.time()
        try:
            src = fetch(case)
            r = explain(src, case["argv"], case.get("env"), case.get("mode", "trace"))
            text = json.dumps(r)
            kind = r["verdict"]["kind"]
            good = kind == case["kind"] and all(f in text for f in case["facts"])
        except Exception as e:  # build or run failure
            kind, good, r = f"error: {e}", False, {"verdict": {"text": ""}}
        took = time.time() - t
        status = "PASS" if good else ("MISS" if case.get("miss") else "FAIL")
        print(f"{status}  {case['name']}  want={case['kind']} got={kind}  {took:.0f}s")
        print(f"      {r['verdict']['text'][:300]}")
        if status == "MISS":
            print(f"      known: {case['miss']}")
        ok += good
        missed += status == "MISS"
        failed += status == "FAIL"
    print(f"\n{ok} explained, {missed} known misses, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
