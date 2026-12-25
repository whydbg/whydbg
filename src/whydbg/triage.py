"""whydbg triage: group a fuzzer's crashes by root cause and rate them.

    whydbg-triage ./target crashes/ [-- args with @@]

Each input is run under GDB + whydbg (`why explain --json`). Crashes are
grouped by what caused them (where the memory was allocated, freed and
overwritten), not by the stack at the crash, so one bug reached through
different paths is one group. For every group whydbg looks for the bytes
of the input that ended up in the program counter or in the corrupted
memory: that, and the kind of bug, gives the exploitability rating.

Runs where GDB and the target run (the Linux container on macOS). No GDB
module is imported here: this is a plain Python program that drives GDB.
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import hashlib
import json
import os
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from whydbg import timeline as tl

HERE = os.path.dirname(os.path.abspath(__file__))
GDBINIT = os.path.join(HERE, "gdbinit.py")

# exploitability levels, most severe first
LEVELS = ["EXPLOITABLE", "LIKELY", "POSSIBLE", "UNLIKELY", "UNKNOWN"]


# ------------------------------------------------------------------ running

def _elf_machine(path: str) -> Optional[int]:
    try:
        with open(path, "rb") as fh:
            head = fh.read(20)
    except OSError:
        return None
    if head[:4] != b"\x7fELF":
        return None
    return int.from_bytes(head[18:20], "little")


def _gdb_for(program: str) -> str:
    host = {"x86_64": 62, "aarch64": 183}.get(os.uname().machine)
    machine = _elf_machine(program)
    return "gdb-multiarch" if machine and host and machine != host else "gdb"


def run_one(program: str, crash: str, args: List[str], stdin: bool, timeout: int) -> dict:
    """Crash one input under GDB and return whydbg's explain report."""
    argv = [crash if a == "@@" else a for a in args]
    line = " ".join(shlex.quote(a) for a in argv)
    if stdin:
        line += f" < {shlex.quote(crash)}"
    t0 = time.time()
    cmd = [_gdb_for(program), "-q", "-nx", "-batch",
           "-ex", "set debuginfod enabled off",
           "-ex", "set startup-with-shell on",
           "-x", GDBINIT,
           "-ex", f"set args {line}",
           "-ex", "why run",
           "-ex", "why explain --json",
           program]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                              env=dict(os.environ, WHYDBG_AUTO="1"))
        out = proc.stdout + "\n" + proc.stderr
    except subprocess.TimeoutExpired:
        return {"error": f"timed out after {timeout}s", "seconds": time.time() - t0}
    js = next((l for l in reversed(out.splitlines()) if l.startswith("{")), None)
    if js is None:
        import re as _re
        lines = [_re.sub(r"\x1b\[[0-9;]*m", "", l).strip() for l in out.splitlines()]
        errs = [l for l in lines if "Error" in l or "error" in l or "Exception" in l]
        tail = (errs or [l for l in lines if l])[-3:]
        no_crash = any("exited" in l or "not stopped by a signal" in l for l in tail)
        return {"error": "no crash" if no_crash else (" / ".join(tail) or "no output"),
                "seconds": time.time() - t0}
    r = json.loads(js)
    r["seconds"] = time.time() - t0
    return r


# ----------------------------------------------------------- root cause key

def _site_key(site: Optional[dict]) -> str:
    if not site:
        return "?"
    if site.get("file"):
        return f"{site.get('func') or '?'}:{os.path.basename(site['file'])}:{site.get('line')}"
    pc = tl.num(site.get("pc"))
    if site.get("func") and pc:  # stripped binary: instruction text and address
        return f"`{site['func']}` at 0x{pc:x}"
    return site.get("func") or (f"0x{pc:x}" if pc else "?")


def root_cause(r: dict) -> Tuple[str, ...]:
    """What caused the crash, independent of the path that reached it."""
    kind = (r.get("verdict") or {}).get("kind", "unknown")
    steps = tl.story(r.get("chain") or [])
    by = lambda label: [s for s in steps if s["label"] == label]  # noqa: E731
    alloc = by("allocated")
    freed = by("freed") + by("moved")
    writes = by("wrote")
    if kind == "use-after-free":
        return (kind, _site_key(alloc[0]["site"]) if alloc else "?",
                _site_key(freed[0]["site"]) if freed else "?")
    if kind == "heap-overflow":
        return (kind, _site_key(writes[0]["site"]) if writes else _site_key(r.get("crash_site")),
                _site_key(alloc[0]["site"]) if alloc else "?")
    if kind == "double-free":
        return (kind,) + tuple(_site_key(s["site"]) for s in freed[:2])
    if kind == "stack-buffer-overflow":
        return (kind, _site_key(r.get("crash_site")),
                _site_key(writes[0]["site"]) if writes else "?")
    if kind == "control-flow-hijack":
        slot = (r.get("verdict") or {}).get("slot")
        return (kind, _site_key(writes[-1]["site"]) if writes else "?", str(slot))
    return (kind, _site_key(r.get("crash_site")))


def stack_key(r: dict, depth: int = 3) -> Tuple[str, ...]:
    """The usual fuzzer dedup key: the top frames of the crashing stack."""
    frames = [f for f in r.get("backtrace") or [] if f.get("file")]
    return tuple(_site_key(f) for f in frames[:depth]) or (_site_key(r.get("crash_site")),)


# -------------------------------------------------------- input provenance

def find_in_input(data: bytes, value: Optional[int]) -> Optional[Tuple[int, int]]:
    """(offset, length) of the longest little-endian piece of value found in data.

    Pointer-sized values lose their top bytes on the way (canonical
    addresses, AArch64 top-byte-ignore), so try the low 8, 7, ... 4 bytes."""
    if value is None:
        return None
    raw = value.to_bytes(8, "little")
    for n in range(8, 3, -1):
        piece = raw[:n]
        if piece.count(0) > n // 2:  # mostly zero: matches anywhere, says nothing
            continue
        at = data.find(piece)
        if at >= 0:
            return at, n
    return None


@dataclass
class Provenance:
    what: str          # "program counter", "write at heap_overflow.c:13", ...
    value: int
    offset: int
    length: int
    raw: bytes = b""

    def text(self) -> str:
        return (f"{self.what} ← input bytes {self.offset}..{self.offset + self.length - 1}"
                f"  [{self.raw.hex(' ')}]")

    def to_dict(self) -> dict:
        return {"what": self.what, "value": hex(self.value), "offset": self.offset,
                "length": self.length, "bytes": self.raw.hex()}


def provenance(r: dict, data: bytes) -> List[Provenance]:
    out: List[Provenance] = []
    for b in r.get("bad_values") or []:
        v = tl.num(b.get("value"))
        hit = find_in_input(data, v)
        if hit and all(p.value != v for p in out):
            out.append(Provenance(b.get("source", "value"), v, *hit, data[hit[0]:hit[0] + hit[1]]))
    for s in tl.story(r.get("chain") or []):
        if s["kind"] != "write":
            continue
        v = tl.num(s.get("new"))
        hit = find_in_input(data, v)
        if hit and all(p.value != v for p in out):
            out.append(Provenance(f"value written at {tl.site_str(s.get('site'))}", v, *hit,
                                  data[hit[0]:hit[0] + hit[1]]))
    return out


# ----------------------------------------------------------- exploitability

def rate(r: dict, prov: List[Provenance]) -> Tuple[str, str]:
    kind = (r.get("verdict") or {}).get("kind", "unknown")
    pc_from_input = next((p for p in prov if p.what == "program counter"), None)
    if pc_from_input:
        return "EXPLOITABLE", (f"program counter comes from input bytes "
                               f"{pc_from_input.offset}..{pc_from_input.offset + pc_from_input.length - 1}")
    bad_pc = any(b.get("source") == "program counter" for b in r.get("bad_values") or [])
    meta = any("overwritten" in (s.get("reason") or "") for s in r.get("suspect_locations") or [])
    if kind == "use-after-free":
        if bad_pc:
            return "LIKELY", "call through a function pointer in freed, reused memory"
        if prov:
            return "LIKELY", "freed memory reused and filled with input bytes"
        return "LIKELY", "freed memory is used after it was reallocated"
    if kind == "heap-overflow":
        if prov and meta:
            return "LIKELY", "allocator metadata overwritten with input bytes"
        if prov:
            return "LIKELY", "heap overflow with input bytes"
        return "POSSIBLE", "heap overflow"
    if kind == "double-free":
        return "LIKELY", "double free: the allocator can hand out one block twice"
    if kind == "invalid-free":
        return "POSSIBLE", "free() of a pointer malloc never returned"
    if kind == "stack-buffer-overflow":
        return "POSSIBLE", "stack overflow stopped by the canary"
    if kind == "control-flow-hijack":
        return "LIKELY", "function pointer overwritten: the program jumps where the data says"
    if kind == "memory-corruption":
        return "POSSIBLE", "corrupted memory"
    if kind == "null-deref":
        return "UNLIKELY", "null pointer dereference"
    if bad_pc:
        return "POSSIBLE", "wild program counter"
    return "UNKNOWN", "crash not classified"


# ------------------------------------------------------------------ groups

@dataclass
class Group:
    key: Tuple[str, ...]
    level: str = "UNKNOWN"
    why: str = ""
    verdict: str = ""
    inputs: List[str] = field(default_factory=list)
    stacks: set = field(default_factory=set)
    provenance: List[Provenance] = field(default_factory=list)
    sample: Optional[dict] = None

    @property
    def kind(self) -> str:
        return self.key[0]

    def to_dict(self) -> dict:
        return {"root_cause": list(self.key), "kind": self.kind, "exploitability": self.level,
                "reason": self.why, "verdict": self.verdict, "count": len(self.inputs),
                "stack_buckets": len(self.stacks), "inputs": self.inputs,
                "provenance": [p.to_dict() for p in self.provenance]}


def triage(program: str, crashes: List[str], args: List[str], stdin: bool = False,
           jobs: int = 0, timeout: int = 120, progress=None) -> Tuple[List[Group], List[Tuple[str, str]]]:
    groups: Dict[Tuple[str, ...], Group] = {}
    failed: List[Tuple[str, str]] = []
    jobs = jobs or min(8, os.cpu_count() or 2)
    with cf.ThreadPoolExecutor(jobs) as pool:
        futs = {pool.submit(run_one, program, c, args, stdin, timeout): c for c in crashes}
        for k, fut in enumerate(cf.as_completed(futs), 1):
            crash = futs[fut]
            r = fut.result()
            if progress:
                progress(k, len(crashes))
            if "error" in r:
                failed.append((crash, r["error"]))
                continue
            with open(crash, "rb") as fh:
                data = fh.read()
            key = root_cause(r)
            g = groups.setdefault(key, Group(key))
            g.inputs.append(crash)
            g.stacks.add(stack_key(r))
            prov = provenance(r, data)
            level, why = rate(r, prov)
            # keep the most severe rating seen in the group, with its evidence
            if g.sample is None or LEVELS.index(level) < LEVELS.index(g.level):
                g.level, g.why, g.provenance, g.sample = level, why, prov, r
                g.verdict = (r.get("verdict") or {}).get("text", "")
    ordered = sorted(groups.values(), key=lambda g: (LEVELS.index(g.level), -len(g.inputs)))
    for g in ordered:
        g.inputs.sort()
    return ordered, failed


# ------------------------------------------------------------------ output

_TTY = sys.stdout.isatty()


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _TTY else text


LEVEL_STYLE = {"EXPLOITABLE": "1;31", "LIKELY": "31", "POSSIBLE": "33", "UNLIKELY": "2", "UNKNOWN": "2"}


def format_groups(groups: List[Group], failed: List[Tuple[str, str]], total: int, seconds: float) -> str:
    out = []
    crashed = sum(len(g.inputs) for g in groups)
    stack_buckets = len({s for g in groups for s in g.stacks})
    head = (f" {_c('1;36', 'whydbg triage')}  {crashed} crashes  →  "
            f"{_c('1', f'{len(groups)} root cause' + ('s' if len(groups) != 1 else ''))}")
    out.append("")
    out.append(head + _c("2", f"   (top-3-frame stack hash: {stack_buckets} buckets · {seconds:.0f}s)"))
    out.append("")
    for n, g in enumerate(groups, 1):
        title = tl.KIND_TITLE.get(g.kind, g.kind)
        level = _c(LEVEL_STYLE[g.level], f"{g.level:<11}")
        count = f"{len(g.inputs)} crash" + ("es" if len(g.inputs) != 1 else "")
        stacks = f", {len(g.stacks)} stacks" if len(g.stacks) > 1 else ""
        out.append(f" {_c('1', f'#{n}')} {level} {_c('1', title)}  {_c('2', count + stacks)}")
        out.append(f"    {_c('2', 'cause ')} {_cause_line(g)}")
        out.append(f"    {_c('2', 'why   ')} {g.why}")
        for p in g.provenance[:2]:
            out.append(f"    {_c('2', 'input ')} {_c('33', p.text())}")
        out.append(f"    {_c('2', 'repro ')} {os.path.relpath(min(g.inputs, key=os.path.getsize))}")
        out.append("")
    if failed:
        nocrash = [c for c, e in failed if e == "no crash"]
        other = [(c, e) for c, e in failed if e != "no crash"]
        if nocrash:
            out.append(_c("2", f" {len(nocrash)} input(s) did not crash under GDB"))
        for c, e in other[:5]:
            out.append(_c("33", f" ! {os.path.relpath(c)}: {e}"))
        out.append("")
    return "\n".join(out)


def _cause_line(g: Group) -> str:
    k = g.key
    pretty = lambda s: s.replace(":", " (", 1).replace(":", ":", 1) + ")" if s.count(":") == 2 else s  # noqa: E731
    if g.kind == "use-after-free":
        return f"allocated at {pretty(k[1])}, freed at {pretty(k[2])}, used after reuse"
    if g.kind == "heap-overflow":
        return f"{pretty(k[1])} writes past the block from {pretty(k[2])}"
    if g.kind == "double-free":
        return "freed at " + " and again at ".join(pretty(s) for s in k[1:])
    if g.kind == "stack-buffer-overflow":
        return f"in {pretty(k[1])}, first write at {pretty(k[2])}"
    if g.kind == "control-flow-hijack":
        slot = tl.num(k[2]) if k[2] not in ("None", "?") else None
        return (f"function pointer at {hex(slot) if slot else '?'} overwritten at {k[1]}")
    return f"at {pretty(k[1])}" if len(k) > 1 else g.verdict


# -------------------------------------------------------------------- main

def collect(paths: List[str]) -> List[str]:
    out = []
    for p in paths:
        if os.path.isdir(p):
            for name in sorted(os.listdir(p)):
                full = os.path.join(p, name)
                if os.path.isfile(full) and not name.startswith(".") and name != "README.txt":
                    out.append(full)
        elif os.path.isfile(p):
            out.append(p)
    return out


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    target_args: List[str] = ["@@"]
    if "--" in argv:
        cut = argv.index("--")
        target_args = argv[cut + 1:] or ["@@"]
        argv = argv[:cut]
    ap = argparse.ArgumentParser(prog="whydbg triage",
                                 description="Group crashes by root cause and rate exploitability.")
    ap.add_argument("program")
    ap.add_argument("crashes", nargs="+", help="crash files or directories (AFL++ crashes/, ...)")
    ap.add_argument("--stdin", action="store_true", help="feed each input on stdin instead of @@")
    ap.add_argument("-j", "--jobs", type=int, default=0)
    ap.add_argument("--timeout", type=int, default=0,
                    help="seconds per input (default 120, 600 under qemu-user)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if a.stdin and target_args == ["@@"]:
        target_args = []
    if not a.timeout:  # qemu single-steps watched runs: much slower
        a.timeout = 600 if _gdb_for(a.program) == "gdb-multiarch" else 120
    crashes = collect(a.crashes)
    if not crashes:
        print("whydbg triage: no input files found", file=sys.stderr)
        return 2

    def progress(k: int, n: int) -> None:
        if _TTY and not a.json:
            bar = "█" * (24 * k // n) + "░" * (24 - 24 * k // n)
            sys.stderr.write(f"\r {_c('36', '▸')} running crashes  {bar}  {k}/{n} ")
            sys.stderr.flush()

    t0 = time.time()
    groups, failed = triage(a.program, crashes, target_args, a.stdin, a.jobs, a.timeout, progress)
    if _TTY and not a.json:
        sys.stderr.write("\r" + " " * 60 + "\r")
    if a.json:
        print(json.dumps({"program": a.program, "inputs": len(crashes),
                          "groups": [g.to_dict() for g in groups],
                          "failed": [{"input": c, "error": e} for c, e in failed]}, indent=2))
    else:
        print(format_groups(groups, failed, len(crashes), time.time() - t0))
    return 0 if groups else 1


if __name__ == "__main__":
    sys.exit(main())
