"""`why struct`: the layout of a heap object, recovered from the running program.

No debug info needed. The blocks that came from the same allocation site (or,
without heap tracking, have the same size) are instances of one type. Every
8-byte slot of every instance is classified by what it holds: a function
pointer, a pointer to another block (of which type), a pointer to a string,
a small integer, text, zero. A recorded call (`why func --trace`) adds the
instructions that read and wrote each offset, and their access sizes.

The result is a C declaration that `why export` hands to IDA, Binary Ninja
and Ghidra.
"""

from __future__ import annotations

import json
import os
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import gdb  # type: ignore

from whydbg import funcview as fv
from whydbg import gdb_plugin as gp
from whydbg import recorder

DECLS: Dict[str, str] = {}  # type name -> C declaration, for `why export`
MAX_INSTANCES = 64


@dataclass
class Slot:
    offset: int
    size: int
    kind: str  # fptr, ptr, self, heap, str, char, int, zero, raw
    ctype: str
    name: str
    samples: List[str] = field(default_factory=list)
    reads: List[str] = field(default_factory=list)
    writes: List[str] = field(default_factory=list)
    pcs: List[Tuple[int, bool]] = field(default_factory=list)  # (instruction, is a store)


@dataclass
class Layout:
    name: str
    size: int
    instances: List[int]
    group: str  # how the instances were found
    slots: List[Slot]
    debug_type: Optional[str] = None

    def c(self) -> str:
        out = [f"struct {self.name} {{  /* {self.size} bytes; {self.group} */"]
        for s in self.slots:
            decl = f"{s.ctype} {s.name}"
            if s.kind == "fptr":
                decl = f"void (*{s.name})()"
            elif "[" in s.ctype:
                base, arr = s.ctype.split("[", 1)
                decl = f"{base} {s.name}[{arr}"
            note = [f"+{s.offset:#04x}"]
            if s.samples:
                note.append(", ".join(s.samples[:2]))
            if s.writes:
                note.append("written at " + ", ".join(s.writes[:2]))
            if s.reads:
                note.append("read at " + ", ".join(s.reads[:2]))
            out.append(f"    {decl};".ljust(34) + f" // {' · '.join(note)}")
        out.append("};")
        return "\n".join(out)


def _instances(addr: int, heap) -> Tuple[List[int], int, str, str]:
    """(user addresses, user size, type name, how they were grouped)."""
    c = heap.find(addr)
    if c is None:
        raise gdb.GdbError(f"why struct: {addr:#x} is not in a heap block")
    live = gp.TRACKER.current(c.user)
    if live is not None and live.alloc.frames:
        site = live.alloc.frames[0]
        same = [a for a in gp.TRACKER.allocations if a.live and a.alloc.frames
                and a.alloc.frames[0].pc == site.pc]
        img = fv.image(site.pc)
        tag = f"{site.pc - img[1]:x}" if img else f"{site.pc:x}"
        name = f"{site.func}_obj" if site.func and site.file else f"obj_{tag}"
        return ([a.addr for a in same][:MAX_INSTANCES], live.size, name,
                f"{len(same)} live block(s) allocated at {fv.site_text(site)}")
    same = [x.user for x in heap.chunks if x.size == c.size and x.in_use and not x.bins
            and not x.is_top and x is not heap.chunks[0]]
    if c.user not in same:
        same.insert(0, c.user)
    return (same[:MAX_INSTANCES], c.user_size, f"obj_{c.size:x}",
            f"{len(same)} in-use block(s) of chunk size {c.size:#x} (no heap tracking: grouped by size)")


def _classify(v: int, raw: bytes, namer: fv.Namer, group: List[int], size: int) -> Tuple[str, str]:
    if v == 0:
        return "zero", "0"
    if all(0x20 <= b < 0x7F or b == 0 for b in raw) and raw[0] != 0 and sum(b != 0 for b in raw) >= 2:
        return "char", '"' + raw.split(b"\0")[0].decode() + '"'
    if v >= 0x10000:
        for g in group:
            if g <= v < g + max(size, 1):
                return "self", f"{v:#x} (same type)"
        m = namer.mapping(v)
        if m is not None:
            if "x" in m[2] and fv._is_text(v):
                return "fptr", f"<{fv.label(v)}>"
            if namer.block(v):
                return "heap", namer(v)
            if fv.cstring(v):
                return "str", namer(v)
            return "ptr", namer(v)
    if v < 0x100000000:
        return "int", str(v) if v < 0x10000 else f"{v:#x}"
    return "raw", f"{v:#x}"


TYPES = {"fptr": ("void (*)()", "fn"), "self": (None, "next"), "heap": ("void *", "p"),
         "str": ("char *", "s"), "ptr": ("void *", "p"), "char": ("char", "text"),
         "int": ("size_t", "n"), "zero": ("uint64_t", "field"), "raw": ("uint64_t", "q")}


def infer(addr: int) -> Layout:
    heap = gp.current_heap()
    inst, size, name, group = _instances(addr, heap)
    namer = fv.Namer()
    slots: List[Slot] = []
    for off in range(0, size - size % 8, 8):
        votes: Counter = Counter()
        samples: Dict[str, List[str]] = {}
        for u in inst:
            try:
                raw = gp._read(u + off, 8)
            except Exception:
                continue
            kind, sample = _classify(int.from_bytes(raw, "little"), raw, namer, inst, size)
            votes[kind] += 1
            samples.setdefault(kind, [])
            if sample not in samples[kind]:
                samples[kind].append(sample)
        real = [k for k, _ in votes.most_common() if k != "zero"]
        kind = real[0] if real else "zero"
        ctype, stem = TYPES[kind]
        if kind == "self":
            ctype = f"struct {name} *"
        if kind == "heap":
            target = _target_type(samples["heap"], namer)
            ctype = target or ctype
        slots.append(Slot(off, 8, kind, ctype, f"{stem}_{off:x}", samples.get(kind, [])))
    if size % 8:
        off = size - size % 8
        slots.append(Slot(off, size % 8, "char", f"char[{size % 8}]", f"tail_{off:x}"))
    _evidence(slots, inst, size)
    slots = _merge_text(slots)
    lay = Layout(name, size, inst, group, slots)
    DECLS[name] = lay.c()
    LAYOUTS[name] = lay
    return lay


LAYOUTS: Dict[str, Layout] = {}


def infer_all(limit: int = 16) -> List[Layout]:
    """A layout for every type on the heap: one per allocation site of the
    program (or chunk size), skipping libc's own buffers."""
    heap = gp.current_heap()
    seen, out = set(), []
    for c in heap.chunks:
        if c.is_top or c.bins or not c.in_use or c is heap.chunks[0] or c.size > 0x400:
            continue
        live = gp.TRACKER.current(c.user)
        if live is not None and live.alloc.frames:
            pc = live.alloc.frames[0].pc
            if fv.image(pc) is None or not gp.in_main_executable(pc):
                continue
            key = ("site", pc)
        else:
            key = ("size", c.size)
        if key in seen:
            continue
        seen.add(key)
        try:
            out.append(infer(c.user))
        except gdb.GdbError:
            continue
        if len(out) >= limit:
            break
    return out


def _target_type(samples: List[str], namer: fv.Namer) -> Optional[str]:
    return None  # the pointed-to type is named in the comment (block site and size)


def _evidence(slots: List[Slot], inst: List[int], size: int) -> None:
    rec = recorder.LAST
    if rec is None:
        return
    byoff = {s.offset: s for s in slots}
    for st in rec.steps:
        a = st.access
        if a is None:
            continue
        for u in inst:
            if u <= a.addr < u + size:
                off = a.addr - u
                slot = byoff.get(off - off % 8)
                if slot is None:
                    break
                where = gp.pc_label(st.pc) or f"{st.pc:#x}"
                if (st.pc, a.store) not in slot.pcs:
                    slot.pcs.append((st.pc, a.store))
                lst = slot.writes if a.store else slot.reads
                tag = where + (f" ({a.size} B)" if a.size not in (8, 16) else "")
                if tag not in lst:
                    lst.append(tag)
                if a.size == 1 and slot.kind in ("zero", "int", "raw"):
                    slot.kind, slot.ctype, slot.name = "char", "char", f"text_{slot.offset:x}"
                break


def _merge_text(slots: List[Slot]) -> List[Slot]:
    out: List[Slot] = []
    for s in slots:
        # zero after text is the rest of a char array (NUL padding)
        if s.kind == "zero" and out and out[-1].kind == "char" and not s.writes and not s.reads:
            s.kind = "char"
        if s.kind == "char" and out and out[-1].kind == "char" and out[-1].offset + out[-1].size == s.offset:
            prev = out[-1]
            prev.size += s.size
            prev.samples = prev.samples or s.samples
            prev.reads += [r for r in s.reads if r not in prev.reads]
            prev.writes += [w for w in s.writes if w not in prev.writes]
            prev.pcs += [p for p in s.pcs if p not in prev.pcs]
            continue
        out.append(s)
    for s in out:
        if s.kind == "char":
            s.ctype = f"char[{s.size}]"
    return out


def run(arg: str) -> None:
    flags = {w for w in arg.split() if w.startswith("--")}
    expr = " ".join(w for w in arg.split() if not w.startswith("--"))
    if not gp.is_live():
        raise gdb.GdbError("why struct: the program is not running")
    if not expr:
        raise gdb.GdbError("usage: why struct <address or pointer expression>")
    try:
        val = gdb.parse_and_eval(expr)
        addr = int(val.cast(gdb.lookup_type("long"))) & 0xFFFFFFFFFFFFFFFF
    except gdb.error as e:
        raise gdb.GdbError(f"why struct: {e}")
    lay = infer(addr)
    t = val.type.strip_typedefs()
    if t.code == gdb.TYPE_CODE_PTR and t.target().strip_typedefs().code == gdb.TYPE_CODE_STRUCT:
        lay.debug_type = str(t.target())
    if "--json" in flags:
        print(json.dumps({"name": lay.name, "size": lay.size, "group": lay.group,
                          "instances": lay.instances, "debug_type": lay.debug_type,
                          "slots": [s.__dict__ for s in lay.slots], "c": lay.c()}, default=str))
        return
    print(f" {gp.CYAN}why struct{gp.RESET}  {gp.BOLD}{lay.name}{gp.RESET}  "
          f"{gp.DIM}from {lay.group}{gp.RESET}")
    if lay.debug_type:
        print(f" {gp.DIM}debug info calls it `{lay.debug_type}`; below is what the memory shows{gp.RESET}")
    if recorder.LAST is None:
        print(f" {gp.DIM}`why func --trace` first adds which instructions read and write each field{gp.RESET}")
    print()
    for line in lay.c().split("\n"):
        if "//" in line:
            code, note = line.split("//", 1)
            print(f"   {code}{gp.YELLOW}//{note}{gp.RESET}")
        else:
            print(f"   {line}")
