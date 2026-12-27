"""`why taint`: follow data, both ways.

Backward - `why taint <expr>`: why is this value, or this memory, what it is?
The last instruction that wrote there (re-running with a watchpoint if it is
a tracked heap address), what the value is (attacker-controlled? a pointer
to what?), and everywhere else the same bytes sit now.

Forward - `why taint --input`: where did the input go? Each register, the
program counter and the crash's suspect values are matched back to the
offset in the input they came from (the cyclic-offset idea, for any input).
`why taint --input N` searches memory for the input's bytes at offset N and
lists every place they reached - heap block, stack frame, register.

A static tool shows what instructions exist; this shows where the bytes went.
"""

from __future__ import annotations

import os
import re
import struct
from typing import Dict, List, Optional, Tuple

import gdb  # type: ignore

from whydbg import analysis
from whydbg import funcview as fv
from whydbg import gdb_plugin as gp

MASK64 = 0xFFFFFFFFFFFFFFFF
MAX_HITS = 24


# -- the input ----------------------------------------------------------------

def input_bytes() -> Tuple[bytes, str]:
    """The program's input, and where it came from: a `< file` redirect, or argv."""
    try:
        args = gdb.execute("show args", to_string=True)
    except gdb.error:
        args = ""
    m = re.search(r'"(.*)"', args)
    argline = m.group(1) if m else ""
    red = re.search(r"<\s*(\S+)", argline)
    if red:
        path = red.group(1)
        try:
            with open(path, "rb") as fh:
                return fh.read(), f"stdin (< {path})"
        except OSError as e:
            raise gdb.GdbError(f"why taint: cannot read the input file {path}: {e}")
    argv = [a for a in re.split(r"\s+", argline) if a and not a.startswith("<") and ">" not in a]
    if argv:
        return ("\0".join(argv)).encode(), "argv"
    raise gdb.GdbError("why taint --input: no input found. Run the program with `run < file` "
                       "or `run <args>`, then `why taint --input`.")


# -- scanning memory ----------------------------------------------------------

def _regions() -> List[Tuple[int, int, str]]:
    out = []
    for lo, hi, perms, path in gp.mappings():
        if "r" not in perms or (path and path.startswith("[v")):  # skip [vvar]/[vdso]
            continue
        out.append((lo, hi, path or "anon"))
    return out


def scan(needle: bytes, limit: int = MAX_HITS) -> List[int]:
    """Addresses where `needle` appears in readable memory (data regions first)."""
    hits: List[int] = []
    for lo, hi, path in _regions():
        if path.endswith((".so", ".so.6")) and "heap" not in path:
            continue  # library code/data is rarely where input lands
        data = analysis.read_upto(lo, min(hi - lo, 0x200000))
        i = data.find(needle)
        while i >= 0 and len(hits) < limit:
            hits.append(lo + i)
            i = data.find(needle, i + 1)
        if len(hits) >= limit:
            break
    return hits


def where(addr: int, namer: fv.Namer) -> str:
    b = namer.block(addr)
    if b:
        return b
    for lo, hi, perms, path in gp.mappings():
        if lo <= addr < hi:
            if path == "[stack]":
                return "on the stack"
            return fv.data_label(addr) or (os.path.basename(path) if path else "memory")
    return "unmapped"


# -- registers and PC back to input offsets -----------------------------------

def _registers() -> Dict[str, int]:
    out: Dict[str, int] = {}
    try:
        frame = gdb.selected_frame()
    except gdb.error:
        return out
    arch = frame.architecture().name()
    names = ([f"r{r}" for r in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp", "ip")]
             + [f"r{n}" for n in range(8, 16)]) if "x86-64" in arch else \
            [f"x{n}" for n in range(31)] + ["sp", "pc", "lr"]
    for n in names:
        try:
            out[n] = int(frame.read_register(n)) & MASK64
        except (gdb.error, ValueError):
            pass
    return out


def offset_in(value: int, data: bytes) -> Optional[Tuple[int, int]]:
    """(offset, length) where the low bytes of `value` occur once in the input."""
    raw = struct.pack("<Q", value & MASK64)
    for n in (8, 6, 4):
        probe = raw[:n].rstrip(b"\0") if n < 8 else raw
        if len(probe) < 4:
            continue
        i = data.find(probe)
        if i >= 0 and data.find(probe, i + 1) < 0:
            return i, len(probe)
    return None


def forward(arg: str) -> None:
    data, src = input_bytes()
    namer = fv.Namer()
    words = arg.split()
    nums = [w for w in words if w.lstrip("-").isdigit() or "-" in w and w[0].isdigit()]
    C = gp
    print(f" {C.CYAN}why taint --input{C.RESET}  {C.DIM}{len(data)} bytes from {src}{C.RESET}")
    if nums:  # forward search: where did input[N:] land?
        spec = nums[0]
        if "-" in spec:
            a, b = spec.split("-", 1)
            lo, hi = int(a), int(b) + 1
        else:
            lo = int(spec)
            hi = lo + 8
        needle = data[lo:hi]
        if not needle:
            raise gdb.GdbError(f"why taint: offset {lo} is past the {len(data)}-byte input")
        print(f" {C.DIM}searching memory for input bytes [{lo}:{hi}] = {needle!r}{C.RESET}\n")
        hits = scan(needle)
        if not hits:
            print("   those bytes are not in memory now (overwritten, transformed, or never stored)")
            return
        for a in hits:
            print(f"   {a:#x}  {where(a, namer)}")
        return
    # no offset: map registers, PC and suspect values back to input offsets
    print(f" {C.DIM}which live values came from the input{C.RESET}\n")
    found = False
    regs = _registers()
    pc_names = ("pc", "rip")
    for name, v in regs.items():
        off = offset_in(v, data)
        if off is not None:
            found = True
            star = f"  {C.RED}← program counter{C.RESET}" if name in pc_names else ""
            print(f"   {name} = {v:#x}: input bytes at offset {off[0]}{star}")
    # suspect values from the crash report
    r = _report()
    if r:
        for bv in r.get("bad_values", []):
            off = offset_in(bv["value"], data)
            if off is not None:
                found = True
                print(f"   {bv['source']} = {bv['value']:#x}: input bytes at offset {off[0]}")
    if not found:
        print("   no live register or crash value is a direct copy of the input "
              "(it may be transformed, or narrower than 4 bytes).")
    else:
        print(f"\n {C.DIM}`why taint --input <offset>` shows everywhere those bytes reached{C.RESET}")


def _report() -> Optional[dict]:
    if gp.LAST_REPORT and gp.LAST_REPORT[0] == gp.STOP_ID:
        return gp.LAST_REPORT[1]
    from whydbg import integrations
    return integrations.instant_report()


# -- backward ------------------------------------------------------------------

def backward(expr: str) -> None:
    C = gp
    namer = fv.Namer()
    val = gdb.parse_and_eval(expr)
    value = int(val.cast(gdb.lookup_type("long"))) & MASK64
    addr = None
    try:
        if val.address is not None:
            addr = int(val.address) & MASK64
    except gdb.error:
        pass
    print(f" {C.CYAN}why taint{C.RESET}  {C.BOLD}{expr}{C.RESET} = {namer(value)}")
    # 1. the last write to this storage, if it is a tracked heap address
    target = value if (addr is None or _looks_pointer(val)) else addr
    site = _last_write(addr if addr is not None else value)
    if site:
        print(f" {C.DIM}last written by{C.RESET} {site}")
    # 2. what the value is
    from whydbg import exploit as xp
    ctl = xp.controlled(value)
    if ctl:
        print(f" {C.YELLOW}attacker-controlled: {ctl}{C.RESET}")
    try:
        data, _src = input_bytes()
        off = offset_in(value, data)
        if off:
            print(f" {C.YELLOW}input bytes at offset {off[0]}{C.RESET}")
    except gdb.GdbError:
        pass
    # 3. if it is a pointer, what it points to
    if value >= 0x1000 and analysis.readable(value):
        print(f" points to {where(value, namer)}")
        s = fv.cstring(value)
        if s:
            print(f"   as text: \"{s}\"")
    # 4. everywhere else the same bytes sit
    needle = struct.pack("<Q", value)
    if value >= 0x10000:
        hits = [a for a in scan(needle) if a != addr]
        if hits:
            print(f" {C.DIM}the same 8 bytes also at:{C.RESET}")
            for a in hits[:8]:
                print(f"   {a:#x}  {where(a, namer)}")


def _looks_pointer(val) -> bool:
    try:
        return val.type.strip_typedefs().code == gdb.TYPE_CODE_PTR
    except gdb.error:
        return False


def _last_write(addr: int) -> Optional[str]:
    start = analysis.start_seq_for([addr])
    if not start or not gp.can_restart():
        return None
    print(f"{gp.DIM} ▸ re-running with a watchpoint on {addr:#x}{gp.RESET}", flush=True)
    res = analysis.who_wrote(addr)
    if not res.get("ok") or not res.get("last_write"):
        return None
    w = res["last_write"]
    return f"{analysis._site(w['site'])} (0x{w['old'] or 0:x} → 0x{w['new']:x})"


def run(arg: str) -> None:
    if not gp.is_live():
        raise gdb.GdbError("why taint: the program is not running")
    words = arg.split()
    if "--input" in words:
        forward(" ".join(w for w in words if w != "--input"))
        return
    expr = arg.strip()
    if not expr:
        raise gdb.GdbError("usage: why taint <expr>   (backward)   |   "
                           "why taint --input [offset]   (forward)")
    backward(expr)
