"""The "why" engine, re-execution mode (no rr needed).

explain_crash() looks at a stopped crash, picks memory locations that hold
the bad value or corrupted allocator metadata, then re-runs the program with
hardware watchpoints on them to find the instructions that wrote there.
GDB disables ASLR by default, so heap addresses repeat across runs.
"""

from __future__ import annotations

import os
import textwrap
import shutil
import re
import struct
from typing import Dict, List, Optional, Tuple

import gdb  # type: ignore

from whydbg import gdb_plugin as gp
from whydbg import timeline as tl
from whydbg import heap as heapmod
from whydbg import exploit as xp
from whydbg.tracker import Allocation, Frame

MASK64 = (1 << 64) - 1
MASK56 = (1 << 56) - 1  # aarch64 reports PCs/fault addresses with the top byte cleared
MAX_WATCH = 4  # hardware watchpoint registers on x86-64 and most aarch64 cores
MAX_SCAN = 64 << 20

SIGNALS = {4: "SIGILL", 6: "SIGABRT", 7: "SIGBUS", 8: "SIGFPE", 11: "SIGSEGV"}
ALLOCATOR_PREFIXES = ("_int_", "tcache_", "malloc_", "unlink_chunk", "malloc_consolidate",
                      "__libc_malloc", "__libc_free", "__libc_calloc", "__libc_realloc")
X86_REGS = r"\b(r[abcd]x|r[sd]i|r[sb]p|r(?:8|9|1[0-5]))\b"
ARM_REGS = r"\b(x(?:[12]?\d|30))\b"


# ------------------------------------------------------------------ frames

def frame_of(f: "gdb.Frame") -> Frame:
    sal = f.find_sal()
    name = f.name() or (gp.pc_label(f.pc()) if not sal.symtab else None)
    return Frame(f.pc(), name, sal.symtab.filename if sal.symtab else None,
                 sal.line if sal.symtab else None)


def is_user(f: "gdb.Frame") -> bool:
    if gp.is_system_frame(f):
        return False
    so = gp.objfile_name(f.pc())
    if so is None:
        # the main executable: also stripped code, which has neither
        return (f.name() is not None or f.find_sal().symtab is not None
                or gp.in_main_executable(f.pc()))
    return True


def stack(limit: int = 16) -> List["gdb.Frame"]:
    out: List[gdb.Frame] = []
    f = gdb.newest_frame()
    while f is not None and len(out) < limit:
        out.append(f)
        try:
            f = f.older()
        except gdb.error:
            break
    return out


def first_user(frames: List["gdb.Frame"]) -> Optional["gdb.Frame"]:
    return next((f for f in frames if is_user(f)), None)


_RUST_PANIC_MARKERS = ("rust_panic", "rust_begin_unwind", "begin_panic", "panic_fmt",
                       "__rust_start_panic", "rust_panic_with_hook", "panic_bounds_check")


def rust_panic_info(frames: List["gdb.Frame"]):
    """Recognise a Rust panic (which aborts via SIGABRT with panic=abort) so
    whydbg names it instead of showing the bare pthread_kill/abort frames. The
    frame names are reliable; the panic's own `thread '...' panicked at
    FILE:LINE` message -- printed to stderr before the abort -- names the exact
    index, length and source line better than a post-abort stack can, so whydbg
    points at it rather than guessing from the (often truncated) unwind."""
    names = [(f.name() or "") for f in frames]
    if not any(m in n for n in names for m in _RUST_PANIC_MARKERS):
        return None
    kind = "panic"
    if any("panic_bounds_check" in n for n in names):
        kind = "index-out-of-bounds"
    return {"kind": kind}


def crash_frame_locals(limit: int = 6):
    """The arguments and locals of the frame the crash is in, each rendered the
    way GDB's `print` would -- so a std::string reads as its text and a vector
    as its elements when the pretty-printers are loaded. Returns (rows, raw_stl)
    where rows is [(name, typestr, valuestr, is_arg)] and raw_stl is True if a
    std:: value still printed as its raw _M_ struct (printers are not active).
    Best-effort and bounded: a value that will not read is skipped."""
    try:
        frames = stack(8)
    except gdb.error:
        return [], False
    cf = first_user(frames) or (frames[0] if frames else None)
    if cf is None:
        return [], False
    try:
        block = cf.block()
    except (gdb.error, RuntimeError):
        return [], False
    rows, raw_stl, seen = [], False, set()
    while block is not None:
        for sym in block:
            if not (sym.is_variable or sym.is_argument) or sym.name in seen:
                continue
            seen.add(sym.name)
            try:
                s = str(sym.value(cf))
            except (gdb.error, RuntimeError):
                continue
            t = str(sym.type)
            if "std::" in t and "_M_" in s:
                raw_stl = True
            s = " ".join(s.split())            # collapse multiline container dumps
            if len(s) > 72:
                s = s[:71] + "\u2026"
            rows.append((sym.name, t, s, sym.is_argument))
            if len(rows) >= limit:
                return rows, raw_stl
        if block.function is not None:          # stop at the function's own block
            break
        block = block.superblock
    return rows, raw_stl


def in_allocator(frames: List["gdb.Frame"]) -> bool:
    for f in frames[:8]:
        name = f.name() or ""
        if name in gp.ALLOC_FUNCS or name.startswith(ALLOCATOR_PREFIXES):
            return True
        if is_user(f):
            return False
    return False


def in_free_path(frames: List["gdb.Frame"]) -> bool:
    """True when the crash is inside glibc's free (or C++ operator delete),
    before any user frame: freeing a pointer, not allocating one."""
    for f in frames[:8]:
        name = f.name() or ""
        if "free" in name.lower() or name == "arena_for_chunk" or name.startswith("operator delete"):
            return True
        if is_user(f):
            return False
    return False


# ------------------------------------------------------------ process state

def signal_info() -> dict:
    if not gp.is_live() and gp.connection_type() != "core":
        return {}
    try:
        si = gdb.parse_and_eval("$_siginfo")
        signo = int(si["si_signo"])
    except gdb.error:
        name = gp.LAST_SIGNAL
        return {"signo": gp.CRASH_SIGNALS[name], "name": name} if name in gp.CRASH_SIGNALS else {}
    info = {"signo": signo, "name": SIGNALS.get(signo, f"signal {signo}")}
    if signo in (4, 7, 8, 11):
        try:
            info["fault_addr"] = int(si["_sifields"]["_sigfault"]["si_addr"]) & MASK64
        except gdb.error:
            pass
    return info


def readable(addr: int) -> bool:
    try:
        gp._read(addr, 1)
        return True
    except Exception:
        return False


def abort_message(frames: List["gdb.Frame"]) -> Optional[str]:
    """glibc's abort reason, e.g. "free(): double free detected in tcache 2"."""
    names = ("malloc_printerr", "__malloc_printerr", "__fortify_fail",
             "__libc_message", "__libc_message_impl")
    for name in names:  # most specific first
        for f in frames:
            if f.name() != name:
                continue
            for var in ("str", "msg", "fmt"):
                try:
                    text = f.read_var(var).string()
                except Exception:
                    continue
                if "%" not in text:
                    return text.strip()
    return _abort_msg_var()


def _abort_msg_var() -> Optional[str]:
    """Without libc debug symbols: glibc copies the message into __abort_msg
    (an exported symbol) before it aborts. struct { unsigned size; char msg[]; }"""
    try:
        p = int(gdb.parse_and_eval("*(unsigned long *)&__abort_msg")) & MASK64
        if not p:
            return None
        raw = gp._read(p + 4, 256)
    except Exception:
        return None
    text = raw.split(b"\0", 1)[0].decode("utf-8", "replace").strip()
    # glibc < 2.26: "*** Error in `./prog': double free or corruption (fasttop): 0x... ***"
    m = re.match(r"\*\*\* Error in `[^']*': (.*?)(?:: 0x[0-9a-f]+)? \*\*\*", text)
    if m:
        return m.group(1)
    m = re.match(r"\*\*\* (.*?) \*\*\*", text)  # "*** stack smashing detected ***: terminated"
    if m:
        return m.group(1)
    return text or None


def bad_values(sig: dict) -> List[Tuple[int, str]]:
    """Values that look like the pointer the program crashed on."""
    out: List[Tuple[int, str]] = []
    pc = int(gdb.parse_and_eval("$pc")) & MASK64
    if not readable(pc):
        out.append((pc, "program counter"))
    fa = sig.get("fault_addr")
    if fa and fa >= 0x1000 and not readable(fa):
        out.append((fa, "fault address"))
    try:
        in_lib = not is_user(gdb.newest_frame())
    except gdb.error:
        in_lib = False
    # Inside strlen/memcpy the registers hold the bytes being processed, not
    # pointers: with a known fault address, they only mislead.
    if readable(pc) and sig.get("signo") in (7, 11) and not (in_lib and fa is not None):
        try:
            insn = gdb.execute("x/i $pc", to_string=True).split(":", 1)[-1]
        except gdb.error:
            insn = ""
        arch = gdb.selected_frame().architecture().name()
        regs = re.findall(X86_REGS if "x86-64" in arch else ARM_REGS, insn)
        for reg in dict.fromkeys(regs):
            try:
                v = int(gdb.parse_and_eval(f"${reg}")) & MASK64
            except gdb.error:
                continue
            if v >= 0x10000 and not readable(v):
                out.append((v, f"register {reg}"))
    return out


def guess_fault_addr(sig: dict) -> Optional[int]:
    """When the target gives no si_addr (some remote stubs), look for a null-ish base
    register in the faulting instruction."""
    if sig.get("fault_addr") is not None or sig.get("signo") not in (7, 11):
        return sig.get("fault_addr")
    try:
        pc = int(gdb.parse_and_eval("$pc")) & MASK64
        if not readable(pc):
            return None
        insn = gdb.execute("x/i $pc", to_string=True).split(":", 1)[-1]
    except gdb.error:
        return None
    arch = gdb.selected_frame().architecture().name()
    for reg in re.findall(X86_REGS if "x86-64" in arch else ARM_REGS, insn):
        try:
            v = int(gdb.parse_and_eval(f"${reg}")) & MASK64
        except gdb.error:
            continue
        if v < 0x1000:
            return v
    return None


def find_in_heap(h: heapmod.Heap, value: int, limit: int = 8) -> List[int]:
    size = min(h.end - h.start, MAX_SCAN)
    data = gp._read(h.start, size)
    words = memoryview(data)[: size - size % 8].cast("Q")
    want, want56 = value & MASK64, value & MASK56
    out: List[int] = []
    for i, w in enumerate(words):
        if w == want or (w & MASK56) == want56:
            out.append(h.start + 8 * i)
            if len(out) >= limit:
                break
    return out


# ---------------------------------------------------------------- pointers

def classify(addr: int) -> dict:
    """Where a pointer points, in terms of tracked allocations."""
    hist = gp.TRACKER.history(addr)
    if not hist:
        return {"status": "untracked"}
    cur = gp.TRACKER.current(addr)
    last = hist[-1]
    freed = [a for a in hist if not a.live]
    out = {"allocations": [a.alloc.seq for a in hist]}
    if cur is None:
        out.update(status="dangling", freed_at=last.free.seq)
    elif freed:
        out.update(status="reused", freed_at=freed[-1].free.seq, reused_by=cur.alloc.seq)
    else:
        out.update(status="live", allocated_at=cur.alloc.seq)
    return out


def source_line(f: "gdb.Frame") -> Optional[str]:
    sal = f.find_sal()
    if not sal.symtab:
        return None
    try:
        with open(sal.symtab.fullname()) as fh:
            lines = fh.read().splitlines()
        return lines[sal.line - 1].strip() if 0 < sal.line <= len(lines) else None
    except OSError:
        return None


def stale_in_callers(user: "gdb.Frame", frames: int = 4) -> List[dict]:
    """Stale pointers used on the current line of the callers of the crashing
    frame: a function handed freed memory down, and a callee crashed on it."""
    out: List[dict] = []
    f = user
    for _ in range(frames):
        try:
            f = f.older()
        except gdb.error:
            break
        if f is None or not is_user(f):
            break
        try:
            for p in pointer_locals(f):
                # only memory still free: a "reused" pointer in a caller is
                # usually a fresh one into the new block
                if p["used_at_crash"] and p["status"] == "dangling":
                    out.append(dict(p, frame=frame_of(f).to_dict()))
        except Exception:
            continue
    return out


def int_values(user: "gdb.Frame", frames: int = 3) -> List[dict]:
    """Integer locals and arguments of the crashing frame and its callers: the
    index or offset that sent a pointer out of bounds is usually one of them."""
    out: List[dict] = []
    f = user
    for _ in range(frames):
        if f is None:
            break
        try:
            block = f.block()
        except RuntimeError:
            block = None
        seen = set()
        while block is not None and not (block.is_global or block.is_static):
            for sym in block:
                if not (sym.is_variable or sym.is_argument) or sym.name in seen:
                    continue
                seen.add(sym.name)
                try:
                    v = sym.value(f)
                    t = v.type.strip_typedefs()
                    if t.code in (gdb.TYPE_CODE_INT, gdb.TYPE_CODE_ENUM) and t.sizeof >= 2:
                        out.append({"name": sym.name, "value": int(v), "site": frame_of(f).to_dict()})
                except Exception:
                    continue
            if block.function:
                break
            block = block.superblock
        try:
            f = f.older()
        except gdb.error:
            break
    return out


def _out_of_bounds(r: dict) -> Optional[Tuple[str, List[dict]]]:
    """A pointer used on the crashing line that is far outside the heap block it
    was computed from: name the block and the integer that moved it there."""
    fa = r["signal"].get("fault_addr", r.get("fault_addr_guess"))
    allocs = [a for a in gp.TRACKER.allocations if a.size > 0]

    def owner(addr: int) -> Optional[Allocation]:
        live = [a for a in allocs if a.contains(addr)]
        return (live or [None])[-1]

    # 0. a valid base pointer carried out of range by a large index: the fault
    #    address is exactly base + index*element for an integer seen on the line.
    #    This needs no heap tracking, so it names an indexed OOB in the instant
    #    verdict (`a[i]` with a huge or negative `i`), not just under `why trace`.
    if fa is not None:
        for p in r["pointers"]:
            if not p["used_at_crash"] or p["value"] < 0x10000:
                continue
            base = p["value"]
            if abs(fa - base) < 0x1000:
                continue  # a near miss is an overflow, named by the block logic below
            for iv in r.get("int_values") or []:
                v = iv["value"]
                if abs(v) < 2:
                    continue
                for k in (1, 2, 4, 8, 16, 24, 32, 48, 64):
                    if (base + v * k) & MASK64 != fa:
                        continue
                    d = abs(fa - base)
                    side = "before" if fa < base else "past the end of"
                    a = owner(base)
                    if a is not None:
                        site = _site(a.alloc.frames[0].to_dict()) if a.alloc.frames else "an unknown site"
                        return (f"`{p['name']}` indexed with `{iv['name']}` = {v} reaches {d:#x} bytes "
                                f"{side} the {a.size}-byte block allocated at {site}"), _alloc_steps([a])
                    return (f"`{p['name']}` (0x{base:x}) indexed with `{iv['name']}` = {v} reaches "
                            f"0x{fa:x}, {d:#x} bytes {'before' if fa < base else 'past'} it"), []

    for p in r["pointers"]:
        if not p["used_at_crash"] or p.get("status") != "untracked" or p["value"] < 0x10000:
            continue
        ptr = p["value"]
        if fa is not None and abs(fa - ptr) > 0x1000:
            continue
        # 1. an integer that explains it: ptr - value*k lands inside a block
        found = None
        for iv in r.get("int_values") or []:
            v = iv["value"]
            if abs(v) < 2:
                continue
            for k in (1, 2, 4, 8, 12, 16, 24, 32, 40, 48, 64):
                a = owner(ptr - v * k)
                if a is not None:
                    found = (a, f"; the offset is `{iv['name']}` = {v} times {k} bytes "
                                f"({_site(iv['site'])})")
                    break
            if found:
                break
        # 2. otherwise the nearest block, if it is far (near ones are overflows)
        if found is None:
            best = None
            for a in allocs:
                d = a.addr - ptr if ptr < a.addr else ptr - (a.addr + a.size) + 1
                if 0 < d < (1 << 40) and (best is None or d < best[0]):
                    best = (d, a)
            if best is None or best[0] < 0x1000:
                continue
            found = (best[1], "")
        a, cause = found
        d = a.addr - ptr if ptr < a.addr else ptr - (a.addr + a.size) + 1
        where = f"{d:#x} bytes {'before' if ptr < a.addr else 'past the end of'}"
        site = _site(a.alloc.frames[0].to_dict()) if a.alloc.frames else "an unknown site"
        text = f"`{p['name']}` = {ptr:#x} is {where} the {a.size}-byte block allocated at {site}{cause}"
        return text, _alloc_steps([a])
    # 3. a global or static array indexed with a bad integer: fault - value*k
    #    lands inside a data object (`table[token]` with a garbage token)
    if fa is None:
        return None
    for iv in r.get("int_values") or []:
        v = iv["value"]
        if abs(v) < 0x1000:  # a small index past the end is an overflow, not this
            continue
        for k in (1, 2, 4, 8, 16):
            g = _data_object(fa - v * k)
            if g is None:
                continue
            name, start, size = g
            d = start - fa if fa < start else fa - (start + size) + 1
            where = f"{d:#x} bytes {'before' if fa < start else 'past the end of'}"
            text = (f"the access at {fa:#x} is {where} `{name}` (a {size}-byte global), "
                    f"indexed with `{iv['name']}` = {v}" + (f" times {k} bytes" if k > 1 else "")
                    + f" ({_site(iv['site'])})")
            if 0x10000 <= v & 0xFFFFFFFF and _looks_like_pointer_half(v):
                text += "; that value is the low half of an address: an uninitialized or stale integer"
            return text, []
    return None


# `arr[i]` on the crashing line; captures the array expression and the index.
_ARR_IDX = re.compile(r"(\*?(?:\w+\s*(?:->|\.)\s*)*\w+)\s*\[\s*([^\[\]]+?)\s*\]")
# how a struct names the length of a member array, given the member name {m}
_SIZE_FORMS = ("size{m}", "{m}size", "size_{m}", "{m}_size", "n{m}", "n_{m}",
               "num{m}", "num_{m}", "{m}_count", "{m}count", "{m}_len", "len{m}",
               "{m}_num", "{m}_n", "count_{m}", "len_{m}", "cap{m}", "{m}_cap")


def _frame_for_crash_line(site: dict) -> "Optional[gdb.Frame]":
    """The innermost frame whose source line is the crashing line, so a member
    expression from that line (`f->upvalues`) evaluates in the right scope."""
    try:
        f = gdb.newest_frame()
    except gdb.error:
        return None
    while f is not None:
        try:
            sal = f.find_sal()
        except gdb.error:
            sal = None
        if sal and sal.symtab and sal.line == site.get("line") and \
           (not site.get("func") or (f.name() or "") == site["func"]):
            return f
        try:
            f = f.older()
        except gdb.error:
            return None
    return None


def _sibling_size(container: str, op: str, member: str) -> Optional[Tuple[str, int]]:
    """A struct member that names the length of the array member `member`:
    (name, value). Found by the common `T *arr; int sizearr;` naming."""
    bases = [member]
    if member.endswith("s"):
        bases.append(member[:-1])  # upvalues -> upvalue
    for b in bases:
        for form in _SIZE_FORMS:
            name = form.format(m=b)
            if name == member:
                continue
            try:
                val = gdb.parse_and_eval(f"({container}){op}{name}")
                if val.type.strip_typedefs().code != gdb.TYPE_CODE_INT:
                    continue
                return name, int(val)
            except (gdb.error, ValueError, TypeError):
                continue
    return None


def _loop_bound(frame: "gdb.Frame", site: dict, idx: str) -> Optional[int]:
    """If `idx` counts up in a `for (idx = 0; idx < BOUND; ...)` on or just above
    the crashing line, the evaluated BOUND; else None. This is the strong signal
    that a loop was written to run past the array, NULL pointer or not."""
    try:
        src = open(frame.find_sal().symtab.fullname()).read().splitlines()
    except (gdb.error, OSError, AttributeError):
        return None
    pat = re.compile(r"\bfor\s*\(\s*" + re.escape(idx) + r"\s*=\s*0\s*;\s*"
                     + re.escape(idx) + r"\s*<\s*([^;]+?)\s*;")
    ln = site["line"]
    for k in range(ln, max(ln - 4, 0), -1):  # the crash line and up to 3 above
        if 0 < k <= len(src):
            mm = pat.search(src[k - 1])
            if mm:
                try:
                    return int(gdb.parse_and_eval(mm.group(1).strip()))
                except (gdb.error, ValueError, TypeError):
                    return None
    return None


def _struct_array_oob(r: dict) -> Optional[Tuple[str, List[dict]]]:
    """`arr[i]` where arr is a struct's array member and the same struct has a
    size member: out of bounds even with no heap block (the array lives inside
    an object the allocator never saw as its own chunk, e.g. a Lua Proto).
    Needs debug info for the member names. Two certain signals:
      - a `for (i = 0; i < n; ...)` loop whose n exceeds the size member, so the
        loop overruns the array (this fires even when the array is NULL/size 0);
      - a live (non-NULL) array indexed outside a positive size."""
    line = r.get("crash_line")
    site = r.get("crash_site") or {}
    if not line or not site.get("line"):
        return None
    frame = _frame_for_crash_line(site)
    if frame is None:
        return None
    frame.select()
    for m in _ARR_IDX.finditer(line):
        arr_expr, idx_expr = m.group(1).strip(), m.group(2).strip()
        # signal 0: a bounds check on this very line that the build compiled out
        # (an assert / check_exp): `idx < LIMIT` is written, yet idx is outside
        # it, so the access ran unchecked. Works with a NULL array (size 0 too).
        cb = re.search(re.escape(idx_expr) + r"\s*<(=?)\s*"
                       r"([A-Za-z_]\w*(?:\s*(?:->|\.)\s*\w+)*)", line)
        if cb:
            incl, lim_expr = cb.group(1) == "=", cb.group(2).strip()
            try:
                lim = int(gdb.parse_and_eval(lim_expr))
                iv = int(gdb.parse_and_eval(idx_expr))
            except (gdb.error, ValueError, TypeError):
                lim = None
            if lim is not None and (iv > lim if incl else iv >= lim):
                text = (f"out of bounds: `{arr_expr}[{idx_expr}]` runs with `{idx_expr}` "
                        f"= {iv}, outside the check `{idx_expr} <{'=' if incl else ''} "
                        f"{lim_expr}` (= {lim}) on the same line; that check is an "
                        f"assert the build compiled out, so nothing stopped the access")
                return text, []
        mm = re.match(r"(.+?)\s*(->|\.)\s*(\w+)$", arr_expr)
        if not mm:
            continue
        container, op, member = mm.group(1).strip(), mm.group(2), mm.group(3)
        got = _sibling_size(container, op, member)
        if got is None:
            continue
        size_name, size = got
        if size < 0:
            continue
        els = f"{size} element" + ("" if size == 1 else "s")
        bound = _loop_bound(frame, site, idx_expr)
        if bound is not None and bound > size:
            text = (f"out of bounds: the loop runs `{arr_expr}[{idx_expr}]` for "
                    f"`{idx_expr}` < {bound}, but `{container}{op}{size_name}` = {size} "
                    f"(the array holds {els}); the count is never checked against the size")
            return text, []
        try:
            idx_v = int(gdb.parse_and_eval(idx_expr))
            arr_v = int(gdb.parse_and_eval(arr_expr))
        except (gdb.error, ValueError, TypeError):
            continue
        if arr_v != 0 and size > 0 and (idx_v < 0 or idx_v >= size):
            text = (f"out of bounds: `{arr_expr}[{idx_expr}]` reads index {idx_v}, but "
                    f"`{container}{op}{size_name}` = {size} (the array holds {els})")
            return text, []
    return None


def _data_object(addr: int) -> Optional[Tuple[str, int, int]]:
    """(name, start, size) of the global or static data object covering addr."""
    try:
        out = gdb.execute(f"info symbol {addr:#x}", to_string=True)
    except gdb.error:
        out = ""
    m = re.match(r"(\S+)(?: \+ (\d+))? in section (\.[\w.]+)", out)
    if not m or not m.group(3).startswith((".data", ".rodata", ".bss")):
        return _data_object_from_debug(addr)
    name, off = m.group(1), int(m.group(2) or 0)
    sym = gdb.lookup_static_symbol(name) or gdb.lookup_global_symbol(name)
    if sym is None:
        return None
    size = sym.type.sizeof
    return (name, addr - off, size) if off < size else None


def _data_object_from_debug(addr: int) -> Optional[Tuple[str, int, int]]:
    """Fallback when the ELF symbol table does not name it: the static and
    global variables of the crashing compilation unit, from the debug info."""
    try:
        block = gdb.selected_frame().block()
    except (gdb.error, RuntimeError):
        return None
    for b in (block.static_block, block.global_block):
        if b is None:
            continue
        for sym in b:
            if not sym.is_variable:
                continue
            try:
                v = sym.value()
                start = int(v.address) & MASK64
            except Exception:
                continue
            size = sym.type.sizeof
            if start <= addr < start + size:
                return sym.name, start, size
    return None


def _looks_like_pointer_half(v: int) -> bool:
    """Is v's low 32 bits the low half of a mapped address (heap, stack, code)?"""
    lo = v & 0xFFFFFFFF
    sp = int(gdb.parse_and_eval("$sp")) & MASK64
    pc = int(gdb.parse_and_eval("$pc")) & MASK64
    for base in (sp, pc):
        cand = (base & ~0xFFFFFFFF) | lo
        if readable(cand):
            return True
    return False


def _pointer_values(f: "gdb.Frame", depth: int = 1,
                    globals_too: bool = True) -> List[Tuple[str, str, int]]:
    """(name, type, value) of pointer and reference locals and arguments, plus
    pointer fields of struct locals (`w.slot`), in the frame's innermost scope out."""
    out: List[Tuple[str, str, int]] = []
    try:
        block = f.block()
    except RuntimeError:
        return out

    def visit(name: str, v: "gdb.Value", d: int) -> None:
        t = v.type.strip_typedefs()
        if t.code == gdb.TYPE_CODE_PTR:
            out.append((name, str(v.type), int(v) & MASK64))
        elif t.code in (gdb.TYPE_CODE_REF, getattr(gdb, "TYPE_CODE_RVALUE_REF", -1)):
            try:
                out.append((name, str(v.type), int(v.referenced_value().address) & MASK64))
            except (gdb.error, gdb.MemoryError):
                pass
        elif t.code == gdb.TYPE_CODE_STRUCT and d > 0:
            for field in t.fields():
                if field.name and not field.is_base_class:
                    try:
                        visit(f"{name}.{field.name}", v[field.name], d - 1)
                    except (gdb.error, gdb.MemoryError):
                        pass

    seen = set()
    top = block
    while block is not None and not (block.is_global or block.is_static):
        for sym in block:
            if not (sym.is_variable or sym.is_argument) or sym.name in seen:
                continue
            seen.add(sym.name)
            try:
                visit(sym.name, sym.value(f), depth)
            except Exception:
                continue
        if block.function:
            break
        block = block.superblock
    if globals_too and top is not None:
        # globals and file statics of this source file (`handler`, `name`)
        for scope in (top.static_block, top.global_block):
            if scope is None:
                continue
            for k, sym in enumerate(scope):
                if k > 400:
                    break
                if not sym.is_variable or sym.name in seen:
                    continue
                if (top.function is not None and sym.symtab is not None
                        and sym.symtab.filename != top.function.symtab.filename):
                    continue
                seen.add(sym.name)
                try:
                    visit(sym.name, sym.value(), 0)
                except Exception:
                    continue
    return out


def pointer_locals(f: "gdb.Frame") -> List[dict]:
    line = source_line(f) or ""
    used = set(re.findall(r"[A-Za-z_]\w*", line))
    out = []
    for name, typ, addr in _pointer_values(f):
        parts = name.split(".")
        info = classify(addr)
        if info["status"] == "reused" and looks_valid(typ, addr):
            # The address was freed and handed out again, but what is there now
            # is a sound object of the pointer's type: most likely the pointer
            # was taken from the new block, not kept from the old one.
            info = dict(info, status="live", allocated_at=info["reused_by"], reused_ok=True)
        out.append({"name": name, "type": typ, "value": addr,
                    "used_at_crash": all(p in used for p in parts), **info})
    return out


def looks_valid(typ: str, addr: int) -> bool:
    """Does memory at addr hold a plausible object of type *typ? Every pointer
    field is null or readable, every function pointer points to code; needs at
    least two pointer fields to say yes."""
    try:
        v = gdb.parse_and_eval(f"*({typ}){addr:#x}")
        t = v.type.strip_typedefs()
    except (gdb.error, RuntimeError):
        return False
    if t.code not in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION):
        return False
    checked = 0
    for field in t.fields():
        if not field.name or field.bitpos is None:
            continue
        ft = field.type.strip_typedefs()
        if ft.code != gdb.TYPE_CODE_PTR:
            continue
        try:
            val = int(v[field.name]) & MASK64
        except (gdb.error, gdb.MemoryError):
            return False
        checked += 1
        if val == 0:
            continue
        if ft.target().strip_typedefs().code == gdb.TYPE_CODE_FUNC:
            try:
                if gdb.block_for_pc(val) is None and not gdb.solib_name(val):
                    return False
            except RuntimeError:
                return False
        else:
            try:
                gp._read(val, 1)
            except Exception:
                return False
    return checked >= 2


def stack_arrays(f: "gdb.Frame") -> List[dict]:
    """Local arrays in a frame: name, address, size."""
    out = []
    try:
        block = f.block()
    except RuntimeError:
        return out
    while block is not None and not (block.is_global or block.is_static):
        for sym in block:
            if not sym.is_variable:
                continue
            try:
                v = sym.value(f)
            except Exception:
                continue
            if v.type.strip_typedefs().code == gdb.TYPE_CODE_ARRAY and v.address is not None:
                out.append({"name": sym.name, "addr": int(v.address) & MASK64,
                            "size": v.type.sizeof, "type": str(v.type)})
        if block.function:
            break
        block = block.superblock
    return out


def read_upto(addr: int, size: int) -> bytes:
    """Read up to size bytes, stopping at the first unmapped page."""
    out = b""
    while len(out) < size:
        n = min(size - len(out), 0x1000 - ((addr + len(out)) & 0xfff))
        try:
            out += gp._read(addr + len(out), n)
        except Exception:
            break
    return out


def smash_caller(words: int = 0x400, callee: str = "__stack_chk_fail") -> Optional[int]:
    """The return address into the program just after `call <callee>` (any
    PLT call when callee is "@plt"), found on the stack: the unwinder often
    stops inside glibc's abort path (no libc symbols, or a frame it cannot
    step through)."""
    text = _text_ranges()
    if not text:
        return None
    try:
        sp = int(gdb.parse_and_eval("$sp")) & MASK64
    except gdb.error:
        return None
    raw = read_upto(sp, words * 8)
    for (w,) in struct.iter_unpack("<Q", raw[:len(raw) // 8 * 8]):
        if not any(lo <= w < hi for lo, hi in text):
            continue
        prev = _insn_before(w)
        if prev and callee in prev[1] and prev[1].split()[0] in ("bl", "call", "callq", "blr"):
            return w
    return None


def site_at(pc: int) -> Tuple[Optional[dict], List[dict]]:
    """Source site and local arrays (name, size) of the function containing pc."""
    sal = gdb.find_pc_line(pc - 1)
    try:
        block = gdb.block_for_pc(pc - 1)
    except RuntimeError:
        block = None
    fn = None
    arrays = []
    b = block
    while b is not None and not (b.is_global or b.is_static):
        for sym in b:
            if sym.is_variable and sym.type.strip_typedefs().code == gdb.TYPE_CODE_ARRAY:
                arrays.append({"name": sym.name, "addr": None, "size": sym.type.sizeof,
                               "type": str(sym.type)})
        if b.function:
            fn = b.function.name
            break
        b = b.superblock
    if fn is None:
        try:
            fn = gdb.execute(f"info symbol {pc:#x}", to_string=True).split()[0]
        except (gdb.error, IndexError):
            fn = None
    site = Frame(pc, fn, sal.symtab.filename if sal.symtab else None,
                 sal.line if sal.symtab else None).to_dict()
    return site, arrays


# --------------------------------------------------------- re-execution

class _WriteWatch(gdb.Breakpoint):
    def __init__(self, addr: int, sink: List[dict], record: bool = True):
        super().__init__(f"*(unsigned long *){addr:#x}", gdb.BP_WATCHPOINT, gdb.WP_WRITE,
                         internal=True)
        self.silent = True
        self.addr = addr
        self.sink = sink
        self.record = record
        self.prev = self._value()

    def _value(self) -> Optional[int]:
        try:
            return struct.unpack("<Q", gp._read(self.addr, 8))[0]
        except Exception:
            return None

    def stop(self):
        if not self.record:
            return False
        new = self._value()
        frames = stack(12)
        user = first_user(frames)
        via_ptrs = []
        if user is not None:
            try:
                via_ptrs = [{"name": n, "value": v} for n, _, v in _pointer_values(user)]
            except Exception:
                pass
        pc = frames[0].pc() if frames else None
        insn = _writer_insn(pc) if pc is not None else None
        site = frame_of(user).to_dict() if user else None
        if site and insn and frames and user == frames[0] and site.get("file"):
            # the watchpoint reports the instruction after the store: take the
            # line of the store itself (`*to++ = *from++;`, not the loop test)
            sal = gdb.find_pc_line(insn[0])
            if sal.symtab and sal.line:
                site["line"] = sal.line
        if user is not None and user.name() is not None:
            insn = None  # only shown for stripped code
        self.sink.append({
            "insn": {"addr": insn[0], "asm": insn[1]} if insn else None,
            "via_pointers": via_ptrs,
            "addr": self.addr,
            "old": self.prev,
            "new": new,
            "after_seq": len(gp.TRACKER.events),
            "pc": frames[0].pc() if frames else None,
            "via": frames[0].name() if frames else None,
            "site": site,
            "allocator": in_allocator(frames) or _allocator_write(frames, self.addr),
        })
        self.prev = new
        return False


def _allocator_write(frames: List["gdb.Frame"], addr: int) -> bool:
    """Without libc symbols the allocator's frames have no names: a write from
    libc while a malloc call is in flight, or right after free() of the block,
    is the allocator's own bookkeeping."""
    if not frames or not gp.is_system_frame(frames[0]):
        return False
    # the program's frame called into libc: which function did it call?
    user = next((f for f in frames[1:] if not gp.is_system_frame(f)), None)
    if user is None:
        # the unwinder could not leave libc: right after free() of this block,
        # it is free()'s own link
        ev = gp.TRACKER.events[-1] if gp.TRACKER.events else None
        if ev is not None and ev.kind in ("free", "realloc"):
            a = next((x for x in reversed(gp.TRACKER.allocations) if x.free is ev), None)
            return a is not None and a.chunk_contains(addr)
        return bool(gp._INFLIGHT.get(gp._thread_key()))
    prev = _insn_before(user.pc())
    if not prev:
        return False
    m = re.search(r"<([\w.]+?)(?:@plt)?(?:\+\d+)?>", prev[1])
    callee = m.group(1) if m else ""
    return callee in gp.ALLOC_FUNCS or callee in ("_Znwm", "_ZdlPv", "_ZdlPvm", "_Znam", "_ZdaPv")


def _selected_level() -> int:
    try:
        return gdb.selected_frame().level()
    except gdb.error:
        return 0


def _select_level(level: int) -> None:
    try:
        f = gdb.newest_frame()
        for _ in range(level):
            f = f.older() or f
        f.select()
    except gdb.error:
        pass


def start_seq_for(addrs: List[int]) -> int:
    seqs = [a.alloc.seq for x in addrs for a in gp.TRACKER.chunk_history(x)]
    return min(seqs) if seqs else 0


def _insn(addr: int) -> Optional[Tuple[int, str]]:
    """(length, text) of the instruction at addr."""
    try:
        d = gdb.selected_frame().architecture().disassemble(addr)[0]
        return d["length"], d["asm"]
    except (gdb.error, gdb.MemoryError, IndexError):
        return None


def _insn_before(addr: int, prefer: str = "") -> Optional[Tuple[int, str]]:
    """(address, text) of the instruction that ends exactly at addr.

    x86 cannot be decoded backwards for sure: several start bytes can give an
    instruction ending at addr. Take the one matching `prefer` (a regex), else
    the longest."""
    arch = gdb.selected_frame().architecture().name()
    backs = [4] if "aarch64" in arch else range(2, 16)
    found = []
    for back in backs:
        got = _insn(addr - back)
        if got and got[0] == back and "(bad)" not in got[1]:
            found.append((addr - back, got[1]))
    if prefer:
        hits = [f for f in found if re.search(prefer, f[1])]
        if hits:
            return hits[-1]
    return found[-1] if found else None


def indirect_call() -> Optional[dict]:
    """A call/jump through a corrupted function pointer. Normally the program
    counter is wild (the jump landed on a non-code address). On x86-64 a call to
    a non-canonical address faults on the `call *...` / `jmp *...` instruction
    itself, so pc is still that (readable) instruction and the bad target is its
    operand. Returns the call site, the operand, the wild target, and the memory
    slot the pointer was loaded from (`call *0x...(%rip)`)."""
    pc = int(gdb.parse_and_eval("$pc")) & MASK64
    arch = gdb.selected_frame().architecture().name()
    aarch = "aarch64" in arch
    insn = _insn_text(pc) if readable(pc) else ""
    in_place = (not aarch) and bool(re.match(r"(call|jmp)\s+\*", insn))
    if readable(pc) and not in_place:
        return None
    try:
        if in_place:
            site, asm = pc, insn
            target = None
            m = re.fullmatch(r"(?:call|jmp)\s+\*%(\w+)", asm)  # call *%rax
            if m:
                target = int(gdb.parse_and_eval(f"${m.group(1)}")) & MASK64
        else:
            if aarch:
                ret = int(gdb.parse_and_eval("$x30")) & MASK64
            else:
                ret = struct.unpack("<Q", gp._read(int(gdb.parse_and_eval("$sp")) & MASK64, 8))[0]
            if not readable(ret):
                return None
            before = _insn_before(ret, prefer=r"\b(call|blr|br)\b")
            if not before or not re.search(r"\b(call|blr|br)\b", before[1]):
                return None
            site, asm = before
            target = pc  # the wild pc is the target
    except Exception:
        return None
    out = {"call_site": site, "insn": asm, "slot": None, "target": target}
    m = re.search(r"#\s*(0x[0-9a-f]+)", asm)  # rip-relative: GDB prints the slot address
    if m:
        out["slot"] = int(m.group(1), 16)
        if target is None:
            try:
                target = out["target"] = struct.unpack("<Q", gp._read(out["slot"], 8))[0] & MASK64
            except Exception:
                pass
    else:  # call *0x10(%rax) / call QWORD PTR [rax+0x10]: try current register values
        m = re.search(r"\*(-?0x[0-9a-f]+)?\(%(\w+)\)", asm) or \
            re.search(r"\[(\w+)(?:\s*([+-])\s*(0x[0-9a-f]+))?\]", asm)
        try:
            if m and m.re.pattern.startswith("\\*"):
                base = int(gdb.parse_and_eval(f"${m.group(2)}")) & MASK64
                slot = base + int(m.group(1) or "0", 16)
            elif m:
                base = int(gdb.parse_and_eval(f"${m.group(1)}")) & MASK64
                off = int(m.group(3), 16) if m.group(3) else 0
                slot = base + (off if m.group(2) != "-" else -off)
            else:
                slot = None
            if slot is not None:
                held = struct.unpack("<Q", gp._read(slot, 8))[0] & MASK64
                if target is None:
                    target = out["target"] = held
                if held == target:
                    out["slot"] = slot
        except Exception:
            pass
    if out["slot"] is None and target is not None:  # register call: where was it loaded from?
        out["slot"] = _slot_from_load(site, asm)
    if out["slot"] is None and target is not None:  # last resort: only .data/.bss slot holding it
        hits = find_in_data(target)
        if len(hits) == 1:
            out["slot"] = hits[0]
    # an in-place fault is a hijack only if the operand is really non-executable
    if in_place and (out["target"] is None or readable(out["target"])):
        return None
    return out


def _back_insns(addr: int, n: int) -> List[Tuple[int, str]]:
    """Up to n instructions before addr, nearest first."""
    out = []
    for _ in range(n):
        prev = _insn_before(addr)
        if not prev:
            break
        out.append(prev)
        addr = prev[0]
    return out


def _insns_ending_at(end: int, span: int = 64) -> List[Tuple[int, str]]:
    """The run of instructions that ends exactly at `end`, decoded forwards.

    Forward decoding is reliable on x86 (variable length), unlike walking
    backwards: it picks the longest window start that lands cleanly on `end`."""
    for start in range(max(0, end - span), end):
        insns, a = [], start
        while a < end:
            got = _insn(a)
            if not got or got[0] <= 0 or "(bad)" in got[1]:
                insns = None
                break
            insns.append((a, got[1]))
            a += got[0]
        if insns is not None and a == end:
            return insns
    return []


def _slot_from_load(call_site: int, call_asm: str) -> Optional[int]:
    """Follow the called register back to the load that filled it.

    AArch64: `adrp x0, P; add x0, x0, #A; ldr x1, [x0, #O]; blr x1`.
    x86-64:  `mov 0x...(%rip),%rax  # 0xSLOT; call *%rax`."""
    m = re.search(r"\b(?:blr|br)\s+(x\d+)", call_asm)
    if m:
        reg = m.group(1)
        back = _back_insns(call_site, 12)
        for k, (_, asm) in enumerate(back):
            ld = re.match(rf"ldr\s+{reg},\s*\[(x\d+|sp)(?:,\s*#(-?\d+|-?0x[0-9a-f]+))?\]", asm.strip())
            if not ld:
                continue
            base_reg, off = ld.group(1), int(ld.group(2) or "0", 0)
            base = add = None
            for _, a2 in back[k + 1:]:  # the most recent definitions of the base
                a2 = a2.strip()
                if add is None:
                    m2 = re.match(rf"add\s+{base_reg},\s*{base_reg},\s*#(0x[0-9a-f]+|\d+)", a2)
                    if m2:
                        add = int(m2.group(1), 0)
                        continue
                m3 = re.match(rf"adrp\s+{base_reg},\s*(0x[0-9a-f]+)", a2)
                if m3:
                    base = int(m3.group(1), 16) + (add or 0)
                    break
                if re.match(rf"\w+\s+{base_reg}\b", a2):
                    break  # defined some other way: give up
            if base is not None:
                return base + off
            return None
        return None
    m = re.search(r"call\s+\*%(\w+)", call_asm)
    if m:
        reg = m.group(1)
        for _, asm in reversed(_insns_ending_at(call_site)):  # nearest load first
            if re.search(rf"mov\s+.*,%{reg}\b", asm):
                c = re.search(r"#\s*(0x[0-9a-f]+)", asm)  # rip-relative: GDB's slot comment
                if c:
                    return int(c.group(1), 16)
                a = re.match(rf"mov\s+(0x[0-9a-f]+),%{reg}\b", asm.strip())  # absolute operand
                return int(a.group(1), 16) if a else None
    return None


def _data_ranges() -> List[Tuple[int, int, str]]:
    """(start, end, name) of the program's writable data sections."""
    try:
        text = gdb.execute("maint info sections", to_string=True)
    except gdb.error:
        return []
    out = []
    for m in re.finditer(r"0x([0-9a-f]+)->0x([0-9a-f]+) at 0x[0-9a-f]+: (\.data|\.bss)\b", text):
        out.append((int(m.group(1), 16), int(m.group(2), 16), m.group(3)))
    return out


def find_in_data(value: int, limit: int = 4) -> List[int]:
    """8-aligned addresses in .data/.bss holding value (where a register-called
    function pointer was loaded from: `blr x1` says nothing about memory)."""
    hits = []
    for start, end, _ in _data_ranges():
        if end - start > (64 << 20):
            continue
        try:
            blob = gp._read(start, end - start)
        except Exception:
            continue
        # AArch64 drops the top byte of a branch target (TBI): match the low 7 bytes
        needle = struct.pack("<Q", value & MASK64)[:7]
        at = blob.find(needle)
        while at >= 0 and len(hits) < limit:
            if (start + at) % 8 == 0:
                hits.append(start + at)
            at = blob.find(needle, at + 1)
    return hits


_EXPR = re.compile(r"[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*|\[[^\[\]]*\])*")


def null_operand(f: "gdb.Frame", fa: Optional[int]) -> Optional[dict]:
    """The pointer on the crash line that the faulting access went through:
    `p->upvalues` in `p->upvalues[uv].name` when p->upvalues is NULL. Tries
    every prefix of every member/index chain that is dereferenced next."""
    if fa is None or fa >= 0x10000:
        return None
    line = source_line(f)
    if not line:
        return None
    try:
        old = gdb.selected_frame()
    except gdb.error:
        old = None
    found = None
    try:
        f.select()
        for m in _EXPR.finditer(line.split("//")[0]):
            expr = m.group(0)
            for d in re.finditer(r"->|\[", expr):
                base = expr[: d.start()].strip()
                try:
                    v = gdb.parse_and_eval(base)
                    t = v.type.strip_typedefs()
                    if t.code != gdb.TYPE_CODE_PTR:
                        continue
                    val = int(v) & MASK64
                except (gdb.error, RuntimeError):
                    continue
                # a null (or near-null) base plus a field/array offset: the offset
                # can be a whole page or more for a big struct or index, so allow the
                # offset up to the outer 64 KiB null window, not just one page
                if val <= fa < val + 0x10000:
                    index = None
                    if d.group(0) == "[":
                        inner = re.match(r"\[([^\[\]]*)\]", expr[d.start():])
                        if inner and re.fullmatch(r"\s*[A-Za-z_][\w.>-]*\s*", inner.group(1)):
                            try:
                                index = (inner.group(1).strip(),
                                         int(gdb.parse_and_eval(inner.group(1))))
                            except (gdb.error, RuntimeError):
                                pass
                    cand = {"expr": base, "value": val, "index": index}
                    if found is None or (val == 0 and found["value"] != 0):
                        found = cand
            if found and found["value"] == 0:
                break
        if found is None:
            # not dereferenced on the line: handed to a callee that did
            # (`savestring (redirect->here_doc_eof)` crashing in strlen)
            code = line.split("//")[0]
            for m in _EXPR.finditer(code):
                expr = m.group(0).strip()
                if re.match(r"\s*=(?!=)", code[m.end():]):
                    continue  # being assigned, not used
                try:
                    v = gdb.parse_and_eval(expr)
                    if v.type.strip_typedefs().code != gdb.TYPE_CODE_PTR:
                        continue
                    val = int(v) & MASK64
                except (gdb.error, RuntimeError):
                    continue
                if val <= fa < val + 0x10000:
                    found = {"expr": expr, "value": val, "index": None, "passed": True}
                    if val == 0:
                        break
        if found is not None and re.search(r"->|\.|\[", found["expr"]):
            try:
                found["addr"] = int(gdb.parse_and_eval(f"&({found['expr']})")) & MASK64
            except (gdb.error, RuntimeError):
                pass
    finally:
        if old is not None:
            try:
                old.select()
            except gdb.error:
                pass
    return found


def indexed_oob(f: "gdb.Frame", fa: Optional[int]) -> Optional[dict]:
    """A valid base pointer or array indexed out of range on the crash line:
    `a[i]` or `p->buf[i]` whose element address is the fault address but lands
    far from the base. Source-driven, so it names the step even when the index
    is a literal the registers do not keep, and it needs no heap tracking."""
    if fa is None or fa < 0x10000:
        return None
    line = source_line(f)
    if not line:
        return None
    try:
        old = gdb.selected_frame()
    except gdb.error:
        old = None
    try:
        f.select()
        for m in _EXPR.finditer(line.split("//")[0]):
            expr = m.group(0).strip()
            if "[" not in expr and "->" not in expr and "." not in expr:
                continue
            try:
                if (int(gdb.parse_and_eval(f"&({expr})")) & MASK64) != fa:
                    continue
            except (gdb.error, RuntimeError):
                continue
            cut = max(expr.rfind("["), expr.rfind("->"), expr.rfind("."))
            base = expr[:cut].strip()
            try:
                bv = gdb.parse_and_eval(base)
                bt = bv.type.strip_typedefs()
                if bt.code == gdb.TYPE_CODE_ARRAY:
                    bval = int(bv.address) & MASK64
                elif bt.code == gdb.TYPE_CODE_PTR:
                    bval = int(bv) & MASK64
                else:
                    continue
            except (gdb.error, RuntimeError):
                continue
            if bval == 0 or abs(fa - bval) < 0x1000:
                continue  # null, or a near miss the null/overflow logic owns
            index = None
            mi = re.search(r"\[([^\[\]]+)\]\s*$", expr)
            if mi:
                try:
                    index = (mi.group(1).strip(), int(gdb.parse_and_eval(mi.group(1))))
                except (gdb.error, RuntimeError):
                    pass
            return {"expr": expr, "base": base, "base_value": bval,
                    "addr": fa, "dist": abs(fa - bval), "before": fa < bval, "index": index}
    finally:
        if old is not None:
            try:
                old.select()
            except gdb.error:
                pass
    return None


def uninitialized_field(no: dict) -> Optional[dict]:
    """Was the NULL (or bad) field ever written after malloc returned its
    block? Re-run from that malloc with a watchpoint on the field. No write
    means the program read memory it never initialized."""
    addr = no["addr"]
    block = gp.TRACKER.current(addr)
    if block is None or block.alloc.kind != "malloc":  # calloc zeroes; realloc copies
        return None
    site = block.alloc.frames[0].to_dict() if block.alloc.frames else None
    seq, offset, size = block.alloc.seq, addr - block.addr, block.size
    res = rerun_and_watch([addr], seq)
    if not res.get("ok"):
        return None
    mine = [w for w in res["writes"] if not w["allocator"] and w["addr"] == addr & ~7]
    again = (res.get("stopped") or {}).get("signo")
    return {"expr": no["expr"], "addr": addr, "offset": offset, "size": size,
            "alloc_site": site, "alloc_seq": seq, "written": bool(mine),
            "same_crash": again is not None}


def _text_ranges() -> List[Tuple[int, int]]:
    try:
        text = gdb.execute("maint info sections", to_string=True)
    except gdb.error:
        return []
    return [(int(m.group(1), 16), int(m.group(2), 16)) for m in
            re.finditer(r"0x([0-9a-f]+)->0x([0-9a-f]+) at 0x[0-9a-f]+: \.text\b", text)]


def _code_holder(user: "gdb.Frame", fstart: int, frames: int = 4) -> Optional[dict]:
    """The local (or a field one pointer away from it) that holds or points to
    the address of a function: `fp`, `obj->fn`, or `ci->func` pointing at a slot
    whose first word is that address."""
    f = user
    for _ in range(frames):
        if f is None or not is_user(f):
            break
        for name, typ, p in _pointer_values(f, globals_too=False):
            if p == fstart:
                return {"name": name, "frame": frame_of(f).to_dict()}
            if p < 0x10000:
                continue
            try:
                if struct.unpack("<Q", gp._read(p, 8))[0] == fstart:
                    return {"name": f"*{name}", "frame": frame_of(f).to_dict()}
                v = gdb.parse_and_eval(f"*({typ}){p:#x}")
                t = v.type.strip_typedefs()
            except Exception:
                continue
            if t.code not in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION):
                continue
            for field in t.fields():
                if not field.name or field.type.strip_typedefs().code != gdb.TYPE_CODE_PTR:
                    continue
                try:
                    q = int(v[field.name]) & MASK64
                    if q == fstart or (q >= 0x10000 and
                                       struct.unpack("<Q", gp._read(q, 8))[0] == fstart):
                        return {"name": f"{name}->{field.name}", "frame": frame_of(f).to_dict()}
                except Exception:
                    continue
        try:
            f = f.older()
        except gdb.error:
            break
    return None


def code_as_data(sig: dict, values: List[Tuple[int, str]], user) -> Optional[dict]:
    """A bad value that is machine code: the program loaded a word from inside
    a function as if the function were a data structure. A pointer meant for
    an object holds a function's address instead (type confusion)."""
    if sig.get("signo") not in (7, 11):
        return None
    ranges = _text_ranges()
    fa = sig.get("fault_addr")
    if fa and any(s <= fa < e for s, e in ranges):  # readable, so not among the bad values
        values = [(fa, "fault address")] + list(values)
    for v, why in values:
        v &= MASK64
        if v < 0x10000:
            continue
        needle = struct.pack("<Q", v)
        # the access itself landed in code (`l->hits++` with l = a function)
        hits = [v] if why == "fault address" and any(s <= v < e for s, e in ranges) else []
        for start, end in ([] if hits else ranges):
            if end - start > (64 << 20):
                continue
            try:
                blob = gp._read(start, end - start)
            except Exception:
                continue
            at = blob.find(needle)
            while at >= 0 and len(hits) < 2:
                hits.append(start + at)
                at = blob.find(needle, at + 1)
        if len(hits) != 1:  # absent, or too common to say where it came from
            continue
        try:
            block = gdb.block_for_pc(hits[0])
            while block is not None and block.function is None:
                block = block.superblock
        except RuntimeError:
            block = None
        if block is None:
            continue
        fstart = block.start
        holder = _code_holder(user, fstart) if user else None
        return {"value": v, "source": why, "code_addr": hits[0], "func": block.function.name,
                "func_addr": fstart, "offset": hits[0] - fstart, "holder": holder}
    return None


def section_of(addr: int) -> Optional[str]:
    """ELF section name (".bss", ".data") of an address in the program."""
    try:
        text = gdb.execute("maint info sections", to_string=True)
    except gdb.error:
        return None
    for m in re.finditer(r"0x([0-9a-f]+)->0x([0-9a-f]+) at 0x[0-9a-f]+: (\S+)", text):
        if int(m.group(1), 16) <= addr < int(m.group(2), 16):
            return m.group(3)
    return None


def _writer_insn(pc: int) -> Optional[Tuple[int, str]]:
    """The instruction that made a watchpoint fire: the one at pc while a rep
    string op is still running, else the one just before pc."""
    here = _insn(pc)
    if here and here[1].lstrip().startswith("rep"):
        return pc, here[1]
    return _insn_before(pc, prefer=r"\bmov|stos|movs|\bstr|\bstp|push|\(|\[")


_ENTRY: Optional[int] = None  # the program's entry point (AT_ENTRY); ASLR is off, so it repeats


def _entry_point() -> Optional[int]:
    global _ENTRY
    try:
        m = re.search(r"AT_ENTRY\s.*?(0x[0-9a-f]+)", gdb.execute("info auxv", to_string=True))
        if m:
            _ENTRY = int(m.group(1), 16)
    except gdb.error:
        pass
    return _ENTRY


def _launch_to_entry() -> None:
    """Re-run the program and stop at its entry point (output hidden)."""
    entry = _entry_point()
    if entry:
        # A silent internal breakpoint: `starti` would print "Program stopped."
        bp = gdb.Breakpoint(f"*{entry:#x}", internal=True, temporary=True)
        bp.silent = True
        try:
            with gp.quiet():
                gp.launch()
        finally:
            if bp.is_valid():
                bp.delete()
        return
    tty = gdb.parameter("inferior-tty") or ""
    gdb.execute("set inferior-tty /dev/null", to_string=True)
    try:
        with gp.quiet():
            gdb.execute("starti", to_string=True)
    finally:
        gdb.execute(f"set inferior-tty {tty}" if tty else "set inferior-tty", to_string=True)


def rerun_and_watch(addrs: List[int], start_seq: int, start_func: Optional[str] = None) -> dict:
    """Re-run from the start, stop after heap event #start_seq (or on entry to
    start_func, for stack memory), then watch addrs until the end."""
    if not gp.tracking():
        raise gdb.GdbError("whydbg: tracking is off; use `why track on` before `run`")
    if not gp.can_restart():
        return {"ok": False, "error": "this process cannot be restarted (attached, remote "
                                      "or a core dump): showing what the memory says now"}
    if start_seq <= 0 and not start_func:
        start_func = "@entry"  # not heap memory: watch it from the first instruction
    addrs = list(dict.fromkeys(a & ~7 for a in addrs))[:MAX_WATCH]
    guards: List[int] = []
    if "aarch64" in gdb.selected_frame().architecture().name():
        # AArch64 Linux reports the start of a wide store (stp q, dc zva), which
        # can lie outside an 8-byte watch. GDB then cannot match the hit and
        # re-executes the store forever. Watch the whole 32-byte block, record
        # only the target word.
        addrs = addrs[:1]
        block = addrs[0] & ~31 if addrs else 0
        guards = [block + 8 * k for k in range(4) if addrs and block + 8 * k != addrs[0]]
    level = _selected_level()
    gp.note("re-running with watchpoints on " + ", ".join(f"0x{a:x}" for a in addrs))
    confirm = gdb.parameter("confirm")
    gdb.execute("set confirm off")
    writes: List[dict] = []
    watches: List[_WriteWatch] = []
    hw_param = gdb.parameter("can-use-hw-watchpoints")
    # A watched re-run can be much slower than real time: keep alarm()
    # timeouts (common in CTF binaries) from killing the program.
    gdb.execute("handle SIGALRM nostop noprint nopass", to_string=True)
    try:
        gp.TRACKER.clear()
        gp._reset_inflight()
        if start_func == "@entry":
            _launch_to_entry()
        elif start_func:
            entry = gdb.Breakpoint(start_func, internal=True, temporary=True)
            entry.silent = True
            with gp.quiet():
                gp.launch()
            if entry.is_valid():
                entry.delete()
        else:
            gp.STOP_AT_SEQ = start_seq
            with gp.quiet():
                gp.launch()
            gp.STOP_AT_SEQ = None
            if len(gp.TRACKER.events) != start_seq:
                return {"ok": False, "error": "re-run diverged before the allocation "
                                              f"#{start_seq} (program not deterministic?)"}
        watches = [_WriteWatch(a, writes) for a in addrs] + \
                  [_WriteWatch(g, writes, record=False) for g in guards]
        try:
            stalled = _continue_with_budget(HW_BUDGET if guards else None)
            if stalled:
                # A wide store GDB cannot match to the watchpoint makes it
                # re-execute the store forever: use the exact, slower way.
                for w in watches:
                    if w.is_valid():
                        w.delete()
                watches = []
                gp.STOP_AT_SEQ = None
                gdb.execute(f"set confirm {'on' if confirm else 'off'}")
                return _rerun_stepped(addrs, start_seq, reason="hardware watchpoints stalled")
        except gdb.error as e:
            if "watchpoint" not in str(e).lower():
                raise
            # No usable debug registers (some VMs): fall back to slow software watchpoints.
            for w in watches:
                w.delete()
            gdb.execute("set can-use-hw-watchpoints 0")
            watches = [_WriteWatch(a, writes) for a in addrs]  # software: exact, no guards
            with gp.quiet():
                gdb.execute("continue", to_string=True)
    finally:
        gp.STOP_AT_SEQ = None
        for w in watches:
            if w.is_valid():
                w.delete()
        gdb.execute(f"set confirm {'on' if confirm else 'off'}")
        gdb.execute(f"set can-use-hw-watchpoints {hw_param}", to_string=True)
        gdb.execute("handle SIGALRM nostop noprint pass", to_string=True)
        _select_level(level)
    return {"ok": True, "watched": addrs, "writes": writes, "stopped": signal_info()}


HW_BUDGET = 8.0  # seconds a hardware-watchpoint re-run may take before whydbg gives up on it


def _continue_with_budget(budget: Optional[float]) -> bool:
    """`continue`; after budget seconds interrupt the program. True when interrupted."""
    import signal as _signal
    import threading
    pid = gdb.selected_inferior().pid
    fired = [False]

    def interrupt() -> None:
        fired[0] = True
        try:
            os.kill(pid, _signal.SIGINT)
        except OSError:
            pass

    timer = threading.Timer(budget, interrupt) if budget and pid > 0 else None
    if timer:
        timer.daemon = True
        timer.start()
    try:
        with gp.quiet():
            gdb.execute("continue", to_string=True)
    finally:
        if timer:
            timer.cancel()
    return fired[0] and gp.LAST_SIGNAL not in gp.CRASH_SIGNALS


def _restart_to(seq: Optional[int]) -> bool:
    """Re-run from the start; stop after heap event #seq (None: run to the end)."""
    gp.TRACKER.clear()
    gp._reset_inflight()
    gp.STOP_AT_SEQ = seq
    try:
        with gp.quiet():
            gp.launch()
    finally:
        gp.STOP_AT_SEQ = None
    return seq is None or len(gp.TRACKER.events) == seq


def _rerun_stepped(addrs: List[int], start_seq: int, reason: str = "") -> dict:
    """Exact watchpoints when hardware ones fail (a stalled wide store), in two passes.

    1. Re-run once, reading the watched words at every heap event, to find
       the event intervals in which they changed.
    2. Re-run each such interval alone under software watchpoints (GDB
       single-steps), which keeps single-stepping short."""
    level = _selected_level()
    gp.note("re-running to find when " + ", ".join(f"0x{a:x}" for a in addrs)
            + f" changed ({reason or 'no hardware watchpoints'})")
    writes: List[dict] = []
    hw = gdb.parameter("can-use-hw-watchpoints")
    at_end = False
    try:
        gp.PROBES[:] = addrs
        gp.PROBE_LOG.clear()
        _restart_to(None)
        final = {}
        for a in addrs:
            try:
                final[a] = struct.unpack("<Q", gp._read(a, 8))[0]
            except Exception:
                final[a] = None
        gp.PROBES[:] = []
        points = [(seq, v) for seq, v in gp.PROBE_LOG if seq >= start_seq] + [(None, final)]
        intervals = [(s0, s1) for (s0, v0), (s1, v1) in zip(points, points[1:]) if v0 != v1]
        gp.note(f"{len(intervals)} interval(s) changed them; stepping through each")
        gdb.execute("set can-use-hw-watchpoints 0", to_string=True)
        for s0, s1 in intervals[:6]:
            if not _restart_to(s0):
                return {"ok": False, "error": f"re-run diverged before event #{s0}"}
            watches = [_WriteWatch(a, writes) for a in addrs]
            gp.STOP_AT_SEQ = s1
            try:
                with gp.quiet():
                    gdb.execute("continue", to_string=True)
            finally:
                gp.STOP_AT_SEQ = None
                for w in watches:
                    if w.is_valid():
                        w.delete()
            at_end = s1 is None
        if not at_end:
            _restart_to(None)
    finally:
        gp.PROBES[:] = []
        gdb.execute(f"set can-use-hw-watchpoints {hw}", to_string=True)
        _select_level(level)
    return {"ok": True, "watched": addrs, "writes": writes, "stopped": signal_info(),
            "mode": "stepped", "intervals": len(intervals)}


def who_wrote(addr: int) -> dict:
    start = start_seq_for([addr])
    if not start:
        return {"addr": addr, "ok": False,
                "error": "no tracked heap allocation covers this address"}
    res = rerun_and_watch([addr], start)
    res["addr"] = addr
    if res.get("ok"):
        user_writes = [w for w in res["writes"] if not w["allocator"]]
        res["last_write"] = (user_writes or res["writes"] or [None])[-1]
    return res


# ------------------------------------------------------------- reporting

def _ev(seq: Optional[int]) -> Optional[dict]:
    e = gp.TRACKER.event(seq) if seq else None
    return e.to_dict() if e else None


def _site(d: Optional[dict]) -> str:
    if not d:
        return "??"
    if d.get("file"):
        return f"{d.get('func') or '??'} ({os.path.basename(d['file'])}:{d['line']})"
    return f"{d.get('func') or '??'} (0x{d['pc']:x})"


def _ascii(v: Optional[int]) -> str:
    """' ("d and c")' when a 64-bit value is mostly printable text, else ''."""
    if v is None:
        return ""
    b = v.to_bytes(8, "little").rstrip(b"\0")
    if len(b) >= 4 and all(32 <= c < 127 for c in b):
        return f' ("{b.decode()}")'
    return ""


def _alloc_steps(allocs: List[Allocation]) -> List[dict]:
    steps = []
    for a in allocs:
        steps.append({"order": a.alloc.seq, "kind": a.alloc.kind, "seq": a.alloc.seq,
                      "addr": a.addr, "size": a.size,
                      "site": a.alloc.frames[0].to_dict() if a.alloc.frames else None})
        if a.free:
            steps.append({"order": a.free.seq, "kind": a.free.kind, "seq": a.free.seq,
                          "addr": a.addr,
                          "site": a.free.frames[0].to_dict() if a.free.frames else None})
    return steps


def ensure_tracked() -> bool:
    """If the crash happened without heap tracking, re-run once with it on.

    Returns True when a re-run happened. Needs a restartable target and a
    deterministic program."""
    if gp.TRACKER.events or not gp.can_restart() or not gp.is_live():
        return False
    gp.track_on()
    if gp._BREAKPOINTS and all(getattr(b, "pending", False) for b in gp._BREAKPOINTS):
        return False  # no malloc/free symbols (static, stripped): nothing to track
    gp.note("crashed without heap tracking: re-running with it on")
    gp.TRACKER.clear()
    gp._reset_inflight()
    with gp.quiet():
        gp.launch()
    return True


def size_field_issues(h: heapmod.Heap) -> List[heapmod.HeapIssue]:
    """Compare each live tracked block's chunk header with what malloc gave it."""
    out = []
    for a in gp.TRACKER.allocations:
        if not a.live or not h.start <= a.chunk_addr < h.end:
            continue
        try:
            raw = heapmod.u64(gp._read(a.chunk_addr + 8, 8))
        except Exception:
            continue
        size = raw & ~heapmod.SIZE_BITS
        bad_flags = raw & heapmod.NON_MAIN_ARENA and not gp.connection_type() == "remote"
        # malloc may hand out a chunk up to MINSIZE (0x20) bigger than asked
        # for, when the leftover would be too small to split off.
        if size < a.chunk_size or size >= a.chunk_size + 0x20 or size % 16 or bad_flags:
            out.append(heapmod.HeapIssue(
                a.chunk_addr, f"corrupt chunk size field 0x{raw:x} (block #{a.alloc.seq} "
                              f"needs 0x{a.chunk_size:x})"))
    return out


def _exhaustion_report(sig: dict, ex: dict) -> dict:
    user = ex["user"]
    site = frame_of(user).to_dict() if user else None
    depth = f"{ex['depth']:,}{'+' if ex['depth_capped'] else ''}"
    if ex["cycle"]:
        loop = " → ".join(dict.fromkeys(ex["cycle"]))  # keep order, drop repeats
        text = (f"stack exhaustion: unbounded recursion through {loop}, {depth} frames deep"
                + (f" (recursive call at {_site(ex['call_site'])})" if ex.get("call_site") else "")
                + f"; the stack ran out at {_site(site)}")
    else:
        text = f"stack exhaustion: {depth} frames deep; the stack ran out at {_site(site)}"
    return {
        "signal": sig, "pc": int(gdb.parse_and_eval("$pc")) & MASK64,
        "crash_site": site, "crash_line": source_line(user) if user else None,
        "backtrace": [frame_of(f).to_dict() for f in stack(10)],
        "abort_message": None, "assertion": None, "threads": None, "crashed_in_allocator": False, "unfinished_free": None,
        "bad_values": [], "pointers": [], "int_values": [], "caller_pointers": [],
        "heap_issues": [], "anomalies": [], "suspect_locations": [], "stack_arrays": [],
        "rerun": None, "retracked": False, "fault_addr_guess": None,
        "target": gp.connection_type(), "indirect_call": None,
        "recursion": {"depth": ex["depth"], "cycle": ex["cycle"]},
        "verdict": {"kind": "stack-exhaustion", "text": text},
        "chain": [{"order": 1e18, "kind": "crash", "signal": sig["name"], "site": site,
                   "line": source_line(user) if user else None}],
    }


def _whyguard_report(sig: dict) -> Optional[dict]:
    """If the whyguard LD_PRELOAD allocator is active and the fault lands in one
    of its guard pages (overflow) or a freed, quarantined block (use-after-free),
    name the bug from the registry whyguard exports -- no glibc heap needed. The
    .so is built with -g, so its globals read back as typed values."""
    if sig.get("signo") not in (7, 11):
        return None
    try:
        cnt = int(gdb.parse_and_eval("__whyguard_count"))
        tbl = int(gdb.parse_and_eval("__whyguard_table")) & MASK64
        ps = int(gdb.parse_and_eval("__whyguard_pagesize"))
    except gdb.error:
        return None  # whyguard not loaded
    if tbl == 0 or cnt <= 0 or ps <= 0:
        return None
    fa = sig.get("fault_addr")
    if fa is None:
        fa = guess_fault_addr(sig)
    if fa is None:
        return None
    fa &= MASK64
    REC = 48  # six little-endian uint64
    try:
        raw = gp._read(tbl, min(int(cnt), 1 << 20) * REC)
    except Exception:
        return None
    kind = hit = off = None
    for i in range(min(int(cnt), len(raw) // REC)):
        user, size, base, maplen, state, free_pc = struct.unpack_from("<6Q", raw, i * REC)
        guard = base + maplen - ps
        if state == 1 and guard <= fa < guard + ps:          # into the guard page
            kind, hit, off = "heap-overflow", (user, size, free_pc), fa - (user + size)
            break
        if state == 2 and base <= fa < guard + ps:           # into a freed block
            kind, hit, off = "use-after-free", (user, size, free_pc), fa - user
            break
    if hit is None:
        return None
    user, size, free_pc = hit
    frames = stack()
    uf = first_user(frames)
    site = frame_of(uf).to_dict() if uf else None
    if kind == "heap-overflow":
        extra = f" (+{off} bytes)" if off else ""
        text = (f"heap buffer overflow: {_site(site)} reached 0x{fa:x}, past the end of "
                f"the {size}-byte block at 0x{user:x}{extra} -- caught at the access by "
                f"the whyguard guard page, no rebuild")
    else:
        fsite = None
        if free_pc:
            try:
                fsite, _ = site_at(int(free_pc) & MASK64)
            except Exception:
                fsite = None
        freed = f", freed at {_site(fsite)}" if fsite else ""
        text = (f"use after free: {_site(site)} touched 0x{fa:x} in a {size}-byte block "
                f"at 0x{user:x} that was already freed{freed} -- caught at the access by "
                f"the whyguard quarantine, no rebuild")
    r = {
        "signal": sig, "pc": int(gdb.parse_and_eval("$pc")) & MASK64,
        "crash_site": site, "crash_line": source_line(uf) if uf else None,
        "backtrace": [frame_of(f).to_dict() for f in frames[:10]],
        "abort_message": None, "assertion": None, "threads": gp.thread_info(),
        "crashed_in_allocator": False, "unfinished_free": None,
        "bad_values": [{"value": fa, "source": "fault address"}],
        "pointers": [], "int_values": [], "caller_pointers": [],
        "heap_issues": [], "anomalies": [], "suspect_locations": [], "stack_arrays": [],
        "rerun": None, "retracked": False, "fault_addr_guess": None,
        "target": gp.connection_type(), "indirect_call": None,
        "whyguard": {"block": user, "size": size, "offset": off, "kind": kind},
        "verdict": {"kind": kind, "text": text},
        "chain": [{"order": 1e18, "kind": "crash", "signal": sig["name"], "site": site,
                   "line": source_line(uf) if uf else None}],
    }
    level, why = xp.rate(kind, {})
    if kind == "heap-overflow":  # no glibc chunk here: whyguard owns the allocation
        why = "a write past the end of the block; exploitability depends on what the allocator places after it"
    r["exploit"] = {"rating": level, "reason": why, "lines": []}
    r["mode"] = "instant"
    r["signature"] = signature(r)
    return r


def _stack_exhaustion(sig: dict) -> Optional[dict]:
    """Runaway recursion: the fault is at the stack pointer (the guard page
    below the stack), or the stack is absurdly deep. No re-run needed, and a
    re-run with heap tracking would crawl through every frame."""
    if sig.get("signo") not in (7, 11):
        return None
    try:
        sp = int(gdb.parse_and_eval("$sp")) & MASK64
    except gdb.error:
        return None
    fa = sig.get("fault_addr")
    near_sp = fa is not None and sp - (1 << 16) <= fa <= sp + (1 << 12)
    names: List[str] = []
    depth = 0
    f = gdb.newest_frame()
    first_user_frame = None
    while f is not None and depth < 200000:
        if depth < 600:
            names.append(f.name() or f"{f.pc():#x}")
            if first_user_frame is None and is_user(f):
                first_user_frame = f
        depth += 1
        if not near_sp and depth == 30:
            break  # shallow and not at the stack pointer: not this
        try:
            f = f.older()
        except gdb.error:
            break
    if not near_sp and depth < 30:
        return None
    if not near_sp and depth < 20000:
        return None
    # the repeating cycle: smallest period p with names[i] == names[i + p]
    # (starting past the frames where the stack ran out: library calls, printing)
    cycle: List[str] = []
    for start in range(0, 120, 5):
        body = names[start:start + 400]
        for p_ in range(1, 41):
            if len(body) > 3 * p_ and all(body[i] == body[i + p_] for i in range(len(body) - p_)):
                cycle = body[:p_]
                break
        if cycle or len(body) < 400:
            break
    # the call that recurses: the second frame of the cycle (its line calls the first)
    call_site = None
    if cycle:
        f, seen = gdb.newest_frame(), 0
        for _ in range(600):
            if f is None:
                break
            if f.name() in cycle:
                seen += 1
                if seen == 2:
                    call_site = frame_of(f).to_dict() if is_user(f) else None
                    break
            try:
                f = f.older()
            except gdb.error:
                break
    return {"depth": depth, "depth_capped": depth >= 200000, "cycle": cycle,
            "user": first_user_frame, "call_site": call_site}


def explain_crash(rerun: bool = True) -> dict:
    from whydbg import asan
    if asan.stopped_in_report():
        return asan_report()
    if not signal_info():
        raise gdb.GdbError("whydbg: the program is not stopped by a signal")
    ex = _stack_exhaustion(signal_info())
    if ex is not None:
        r = _exhaustion_report(signal_info(), ex)
        level, why = xp.rate("stack-exhaustion", {})
        r["exploit"] = {"rating": level, "reason": why, "lines": []}
        r["mode"] = "instant"
        r["signature"] = signature(r)
        return r
    wg = _whyguard_report(signal_info())
    if wg is not None:
        return wg
    retracked = ensure_tracked() if rerun else False
    sig = signal_info()
    if not sig:
        raise gdb.GdbError("whydbg: re-running with heap tracking did not crash the same way "
                           "(program not deterministic?)")
    frames = stack()
    user = first_user(frames)
    crashed_in_alloc = in_allocator(frames)
    undone = gp.TRACKER.undo_last_free() if crashed_in_alloc else None
    smash = next((f for f in frames if f.name() == "__stack_chk_fail"), None)
    report: dict = {
        "signal": sig,
        "pc": int(gdb.parse_and_eval("$pc")) & MASK64,
        "crash_site": frame_of(user).to_dict() if user else None,
        "crash_line": source_line(user) if user else None,
        "backtrace": [frame_of(f).to_dict() for f in frames[:10]],
        "abort_message": abort_message(frames),
        "assertion": assertion_info(frames),
        "rust_panic": rust_panic_info(frames),
        "threads": gp.thread_info(),
        "crashed_in_allocator": crashed_in_alloc,
        "free_path": in_free_path(frames),
        "unfinished_free": undone.to_dict() if undone else None,
        "bad_values": [],
        "pointers": pointer_locals(user) if user else [],
        "int_values": int_values(user) if user else [],
        "caller_pointers": stale_in_callers(user) if user else [],
        "heap_issues": [],
        "anomalies": list(gp.TRACKER.anomalies),
        "suspect_locations": [],
        "stack_arrays": stack_arrays(user) if (smash and user) else [],
        "rerun": None,
        "retracked": retracked,
        "fault_addr_guess": guess_fault_addr(sig),
        "target": gp.connection_type(),
        "stack_smashed": bool(smash),
    }
    if user is None and sig.get("signo") in (6, 7, 11) and not smash:
        ret = smash_caller(callee="@plt")
        if ret is not None:
            site, _arrays = site_at(ret)
            report["crash_site"] = site
    if not smash and "stack smashing" in (report["abort_message"] or ""):
        ret = smash_caller()
        if ret is not None:
            site, arrays = site_at(ret)
            report["stack_smashed"] = True
            report["crash_site"] = site
            report["stack_arrays"] = arrays
            report["crash_line"] = None
    try:
        h = gp.current_heap()
    except gdb.GdbError:
        h = None

    values = bad_values(sig)
    for p in report["pointers"]:  # an invalid pointer the crash line used
        if (p["used_at_crash"] and p["status"] == "untracked" and p["value"] >= 0x10000
                and not readable(p["value"])):
            values.append((p["value"], f"pointer `{p['name']}`"))
    locs: Dict[int, str] = {}
    call = indirect_call() if sig.get("signo") in (4, 7, 11) else None
    report["indirect_call"] = call
    if call and call.get("slot") is not None:
        locs[call["slot"]] = (f"function pointer called at 0x{call['call_site']:x} "
                              f"({section_of(call['slot']) or 'memory'})")
    for v, why in values:
        report["bad_values"].append({"value": v, "source": why})
        if h is not None:
            for x in find_in_heap(h, v):
                locs.setdefault(x, f"holds the bad {why} value 0x{v:x}")
    if h is not None:
        tracked = size_field_issues(h)
        # A walk past a corrupted header reads garbage: keep only walker issues
        # before the first header the tracker already knows is wrong.
        first_bad = min((i.addr for i in tracked), default=None)
        issues = tracked + [i for i in h.issues
                            if (first_bad is None or i.addr < first_bad)
                            and all(i.addr != j.addr for j in tracked)]
        report["heap_issues"] = [i.to_dict() for i in issues]
        for i in issues:
            if "corrupt chunk size" in i.message:
                locs.setdefault(i.addr + 8, "chunk size field was overwritten")
            elif "fd overwrite" in i.message:
                locs.setdefault(i.addr + 16, "free-list pointer was overwritten")
        try:
            xp.set_fastbin_heads(gp.LAST_ARENA)
            for prim in xp.heap_primitives(gp._read, h, lambda a: ""):
                if prim["kind"] == "poisoned":
                    link = xp.find_link(gp._read, h, prim["target"])
                    if link:
                        locs.setdefault(link[0], "free-list pointer was overwritten")
                    elif prim.get("chunk") is None:
                        # only the head is left: the link was in the chunk malloc
                        # handed out last from that bin
                        size = int(prim["list"].split("[")[1].rstrip("]"), 16)
                        given = [x for x in gp.TRACKER.allocations if x.chunk_size == size]
                        if given:
                            locs.setdefault(given[-1].addr, f"free-list link of the last chunk malloc "
                                                            f"took from {prim['list']}")
        except Exception:
            pass
        # A bad head in tcache_perthread_struct: malloc copied it there from the
        # link of the chunk it handed out last from that bin. Watch that link.
        tc = h.chunks[0] if h.chunks and h.layout.tcache and h.chunks[0].size == h.layout.tcache_chunk_size else None
        if tc is not None:
            entries = tc.user + h.layout.tcache_count_size * heapmod.TCACHE_MAX_BINS
            for addr in [a for a in locs if entries <= a < entries + 8 * heapmod.TCACHE_MAX_BINS]:
                size = ((addr - entries) // 8 + 2) * 16
                given = [x for x in gp.TRACKER.allocations if x.chunk_size == size]
                if given:
                    del locs[addr]
                    locs.setdefault(given[-1].addr, f"free-list link of the last chunk malloc took "
                                                    f"from tcache[0x{size:x}]")
    # allocator metadata and code pointers first: on AArch64 only one is watched
    rank = lambda r: 0 if ("free-list" in r or "size field" in r or "function pointer" in r) else 1
    locs = dict(sorted(locs.items(), key=lambda kv: rank(kv[1])))
    report["suspect_locations"] = [{"addr": a, "reason": r} for a, r in locs.items()]
    report["code_as_data"] = code_as_data(sig, values, user)
    report["return_hijack"] = return_hijack(sig, report) if not report.get("indirect_call") else None
    try:
        report["null_operand"] = null_operand(user, sig.get("fault_addr", report["fault_addr_guess"])) if user else None
    except Exception:
        report["null_operand"] = None
    try:
        report["indexed_oob"] = indexed_oob(user, sig.get("fault_addr", report["fault_addr_guess"])) if user else None
    except Exception:
        report["indexed_oob"] = None

    can = gp.can_restart() and gp.is_live()
    if rerun and smash and user and report["stack_arrays"] and can:
        # The first write past the end of a local array is the overflow.
        arr = max(report["stack_arrays"], key=lambda x: x["size"])
        end = arr["addr"] + arr["size"]
        report["suspect_locations"].append({"addr": end, "reason": f"just past `{arr['name']}`"})
        report["rerun"] = rerun_and_watch([end], 0, start_func=user.name())
    elif rerun and locs:
        if can:
            targets = list(locs)[:MAX_WATCH]
            report["rerun"] = rerun_and_watch(targets, start_seq_for(targets))
        else:
            report["rerun"] = {"ok": False, "error": "cannot re-run this target (core dump?): "
                                                    "showing what the memory says now"}
    no = report.get("null_operand")
    if rerun and report["rerun"] is None and can and no and no.get("addr"):
        report["uninit"] = uninitialized_field(no)
    if report["rerun"] is not None and crashed_in_alloc:
        gp.TRACKER.undo_last_free()  # the re-run crashed inside the same free()
    report["verdict"], report["chain"] = _verdict(report, h)
    try:
        report["exploit"] = exploit_facts(report, h, user)
    except Exception as e:  # never lose the verdict over the extras
        report["exploit"] = {"error": str(e)}
    report["mode"] = "traced" if gp.TRACKER.events else "instant"
    report["signature"] = signature(report)
    if rerun:  # the crash hint's quick look (no re-run) is not worth reusing
        gp.LAST_REPORT = (gp.STOP_ID, report)
    return report


# ------------------------------------------------------------ exploitation

def _insn_text(pc: int) -> str:
    """The disassembly of the instruction at pc (mnemonic and operands)."""
    try:
        out = gdb.execute(f"x/i {pc:#x}", to_string=True)
    except gdb.error:
        return ""
    return out.split(":", 1)[-1].strip().lstrip("=> ").strip()


def return_hijack(sig: dict, r: dict) -> Optional[dict]:
    """The program counter is not code and came from a `ret`: the link register
    (aarch64) or the qword just popped (x86-64) holds it.

    On x86-64 a `ret` to a non-canonical address faults on the `ret` itself, so
    pc is still the (readable) ret instruction and the bad target is the qword it
    was about to load, already popped to [sp-8]."""
    if sig.get("signo") not in (4, 7, 11):
        return None
    pc = r["pc"]
    arch = gdb.selected_frame().architecture().name()
    aarch = "aarch64" in arch
    ret_in_place = (not aarch) and readable(pc) and bool(
        re.match(r"ret[q]?\b", _insn_text(pc)))
    if readable(pc) and not (aarch and pc % 4) and not ret_in_place:
        return None
    try:
        sp = int(gdb.parse_and_eval("$sp")) & MASK64
        if aarch:
            value = int(gdb.parse_and_eval("$x30")) & MASK64
            if value & MASK56 != pc & MASK56:  # TBI: the top byte is dropped from pc
                return None
            # the frame record (x29, x30) was loaded from the stack: find the slot
            data = read_upto(sp - 0x400, 0x800)
            i = data.find(struct.pack("<Q", value))
            if i < 0:
                return None
            slot = sp - 0x400 + i
        else:
            slot = sp - 8
            value = struct.unpack("<Q", gp._read(slot, 8))[0]
            if ret_in_place:
                if readable(value):  # the popped target is executable: not a hijack
                    return None
            elif value != pc:
                return None
    except (gdb.error, gdb.MemoryError, struct.error):
        return None
    out = {"slot": slot, "value": value, "run_start": None}
    # the overflowing bytes: walk back from the slot while the bytes look like input
    data = read_upto(slot - 0x400, 0x408)
    end = len(data) - 8
    k = end
    while k > 0 and 0x20 <= data[k - 1] < 0x7F:
        k -= 1
    if end - k >= 8 and xp.controlled(value):
        out["run_start"] = slot - (end - k)
    return out


def _is_store(pc: int) -> bool:
    """Does the instruction at pc write memory?"""
    try:
        insn = gdb.execute(f"x/i {pc:#x}", to_string=True).split(":", 1)[-1].strip()
    except gdb.error:
        return False
    insn = insn.lstrip("=> ").strip()
    m = insn.split(None, 1)
    if not m:
        return False
    op, args = m[0], (m[1] if len(m) > 1 else "")
    if op.startswith(("st", "cas", "swp", "ldadd")):  # aarch64
        return op.startswith(("st", "cas", "swp", "ldadd")) and "[" in args
    if op.startswith(("cmp", "test", "lea", "nop", "push", "call", "jmp")):
        return False
    if "(" in args:  # AT&T: the destination is the last operand
        return "(" in args.rsplit(",", 1)[-1]
    if "[" in args:  # Intel
        return "[" in args.split(",", 1)[0]
    return False


def _name_addr(addr: int) -> str:
    """What an address is: a symbol, or the mapping it is in."""
    try:
        out = gdb.execute(f"info symbol {addr:#x}", to_string=True).strip()
        if not out.startswith("No symbol"):
            return out.replace(" in section ", " in ")
    except gdb.error:
        pass
    for lo, hi, perms, path in gp.mappings():
        if lo <= addr < hi:
            name = os.path.basename(path) if path else "anonymous memory"
            return f"{name} {perms}".strip()
    return "unmapped"


def _find_bytes(value: int, user: Optional["gdb.Frame"], h: Optional[heapmod.Heap]) -> Optional[str]:
    """Where else the same 8 bytes sit: a local array or a heap block, i.e.
    where the input landed."""
    needle = struct.pack("<Q", value & MASK64)
    f, frames = user, []
    while f is not None and len(frames) < 6:
        frames.append(f)
        try:
            f = f.older()
        except gdb.error:
            break
    for fr in frames:
        for arr in stack_arrays(fr):
            if not arr["addr"]:
                continue
            data = read_upto(arr["addr"], arr["size"] + 64)
            i = data.find(needle)
            if i >= 0:
                past = f", {i - arr['size']} bytes past its end" if i >= arr["size"] else ""
                return f"at offset {i} of `{arr['name']}` in {fr.name() or '??'}{past}"
    if h is not None:
        for c in h.chunks:
            if c.is_top or c.size > 0x100000:
                continue
            data = read_upto(c.user, c.size - 8)
            i = data.find(needle)
            if i >= 0:
                return f"at offset {i} of the {c.size - 8}-byte heap block at 0x{c.user:x}"
    return None


def exploit_facts(r: dict, h: Optional[heapmod.Heap], user: Optional["gdb.Frame"]) -> dict:
    """What the crash gives an attacker: rating, input bytes recognised in the
    bad values (and their cyclic offset), heap primitives, mitigations."""
    kind = r["verdict"]["kind"]
    facts: dict = {"lines": []}
    pc = r["pc"]
    # values that the input may have reached
    vals: List[Tuple[str, int]] = [(b["source"], b["value"]) for b in r["bad_values"]]
    ic = r.get("indirect_call") or {}
    if ic.get("target") is not None:
        vals.append(("call target", ic["target"]))
    rh = r.get("return_hijack") or {}
    if rh:
        vals.insert(0, ("return address", rh["value"]))
    for i in r["heap_issues"]:
        if "corrupt chunk size" in i["message"]:
            vals.append((f"size field of the chunk at 0x{i['addr']:x}", int(i["message"].rsplit(" ", 1)[-1], 16)))
    for loc in r["suspect_locations"][:4]:
        try:
            raw = struct.unpack("<Q", gp._read(loc["addr"] & ~7, 8))[0]
        except Exception:
            continue
        if all(raw != v for _, v in vals):
            vals.append((f"qword at 0x{loc['addr'] & ~7:x}", raw))
    seen = set()
    for what, v in vals:
        if v in seen:
            continue
        seen.add(v)
        how = xp.controlled(v)
        if not how:
            continue
        facts["controlled"] = True
        if what in ("program counter", "call target", "return address"):
            facts["pc_controlled"] = True
        line = f"{what} = 0x{v:x}: {how}"
        found = _find_bytes(v, user, h)
        if found and what not in ("program counter", "return address"):
            line += f"; the same bytes are {found}"
        elif found:
            line += f"; the bytes are {found}"
        facts["lines"].append(line)
    if rh:
        facts["lines"] = [l for l in facts["lines"] if not l.startswith("program counter")]
    if kind == "control-flow-hijack" and not facts.get("pc_controlled") and not readable(pc):
        facts["lines"].append(f"program counter = 0x{pc:x} ({_name_addr(pc)})")
    if r["signal"].get("signo") in (7, 11) and readable(pc):
        facts["write"] = _is_store(pc)
    facts["indirect_call"] = bool(ic)
    # heap: poisoned free lists, double links, who gets a freed block next
    if h is not None:
        xp.set_fastbin_heads(gp.LAST_ARENA)
        for prim in xp.heap_primitives(gp._read, h, _name_addr):
            facts["lines"].append(prim["text"])
            if prim["kind"] == "poisoned":
                facts["poisoned"] = True
        if kind in ("use-after-free", "memory-corruption", "double-free"):
            for p in r["pointers"] + [{"value": loc["addr"]} for loc in r["suspect_locations"]]:
                c = _free_chunk(h, p["value"])
                nxt = xp.next_owner(h, c, gp._read) if c is not None else None
                if nxt:
                    facts["lines"].append(f"the freed block 0x{c.user:x} is {_where_free(c)}: {nxt}")
                    break
    level, why = xp.rate(kind, facts)
    facts["rating"], facts["reason"] = level, why
    exe = gdb.current_progspace().filename
    cs = xp.checksec(exe) if exe else None
    if cs:
        facts["checksec"] = cs
    facts["glibc"] = h.layout.name if h is not None else None
    if facts["glibc"] is None and gp.libc_flavor() == "musl":
        facts["glibc"] = "musl"
    return facts


def signature(r: dict) -> str:
    """A short id that is the same for crashes with the same cause: the bug
    kind and the program's own frames (crash site, and where the memory was
    allocated and freed when that is known), without addresses or line
    numbers' columns. For grouping a fuzzer's crashes."""
    import hashlib
    parts = [r["verdict"]["kind"]]
    for st in r.get("chain") or []:
        site = st.get("site") or {}
        if st["kind"] in ("malloc", "calloc", "realloc", "free", "crash", "write") and site.get("func"):
            parts.append(f"{st['kind']}:{site.get('func')}:{os.path.basename(site.get('file') or '')}")
    funcs = [f.get("func") for f in r.get("backtrace") or [] if f.get("func") and f.get("file")
             and not str(f.get("file")).startswith(("/usr", ".."))][:3]
    parts += funcs
    return hashlib.sha1("|".join(dict.fromkeys(parts)).encode()).hexdigest()[:12]


def asan_report() -> dict:
    """The report for a stop in AddressSanitizer's error hook: ASan found the
    bug and knows the alloc and free stacks; nothing needs re-running."""
    from whydbg import asan
    frames = stack()
    user = first_user(frames)
    def stack_array(addr: int) -> Optional[str]:
        f = user
        for _ in range(6):
            if f is None:
                break
            for arr in stack_arrays(f):
                rel = addr - arr["addr"]
                if -64 <= rel < arr["size"] + 64:
                    if rel >= arr["size"]:
                        pos = "just past the end of" if rel == arr["size"] else f"{rel - arr['size']} bytes past the end of"
                    elif rel < 0:
                        pos = f"{-rel} bytes before"
                    else:
                        pos = f"{rel} bytes into"
                    return f"{pos} the local array `{arr['name']}` ({arr['size']} bytes) in {f.name() or '??'}"
            try:
                f = f.older()
            except gdb.error:
                break
        return None

    v = asan.report(user, lambda f: frame_of(f).to_dict(), stack_array)
    site = frame_of(user).to_dict() if user else v.get("site")
    r = {
        "signal": {"name": "ASan", "signo": 0}, "pc": int(gdb.parse_and_eval("$pc")) & MASK64,
        "crash_site": site, "crash_line": source_line(user) if user else None,
        "backtrace": [frame_of(f).to_dict() for f in frames[:10]], "abort_message": None,
        "assertion": None, "threads": None,
        "crashed_in_allocator": False, "unfinished_free": None, "bad_values": [],
        "pointers": [], "int_values": [], "caller_pointers": [], "heap_issues": [],
        "anomalies": [], "suspect_locations": [], "stack_arrays": [], "rerun": None,
        "retracked": False, "fault_addr_guess": None, "target": gp.connection_type(),
        "stack_smashed": False, "indirect_call": None, "return_hijack": None,
        "asan": v["asan"],
    }
    r["verdict"] = {"kind": v["kind"], "text": v["text"]}
    r["chain"] = v["chain"] + [{"order": 1e18, "kind": "crash", "signal": "ASan", "site": site,
                                "line": r["crash_line"]}]
    try:
        h = gp.current_heap()
    except gdb.GdbError:
        h = None
    facts = exploit_facts(r, h, user)
    facts["asan"] = True
    facts["write"] = v["asan"]["write"]
    facts["rating"], facts["reason"] = xp.rate(v["kind"], facts)
    if v["asan"]["write"] and v["kind"] in ("use-after-free", "heap-overflow", "out-of-bounds",
                                            "stack-buffer-overflow"):
        facts["write"] = True
        facts["rating"], facts["reason"] = xp.rate(v["kind"], facts)
        if v["kind"] == "stack-buffer-overflow":
            facts["rating"], facts["reason"] = "LIKELY", "stack buffer write (ASan stopped it before the canary)"
    r["exploit"] = facts
    r["mode"] = "asan"
    r["signature"] = signature(r)
    return r


def _fsite(frames) -> str:
    return _site(frames[0].to_dict() if frames else None)


def _verdict(r: dict, h: Optional[heapmod.Heap] = None) -> Tuple[dict, List[dict]]:
    writes = (r.get("rerun") or {}).get("writes", [])
    user_writes = [w for w in writes if not w["allocator"]]
    crash = {"order": 1e18, "kind": "crash", "signal": r["signal"]["name"],
             "site": r["crash_site"], "line": r["crash_line"]}
    write_steps = [{"order": w["after_seq"] + 0.5, "kind": "write", "addr": w["addr"],
                    "old": w["old"], "new": w["new"], "via": w["via"], "site": w["site"]}
                   for w in user_writes]
    abort = f"; glibc then aborted: \"{r['abort_message']}\"" if r["abort_message"] else ""

    def done(kind: str, text: str, steps: List[dict], **extra) -> Tuple[dict, List[dict]]:
        steps = steps + [crash]
        steps.sort(key=lambda x: x["order"])
        return {"kind": kind, "text": text, **extra}, steps

    # A. stack canary
    if r.get("stack_smashed") or any(f.get("func") == "__stack_chk_fail" for f in r["backtrace"]):
        arrays = r.get("stack_arrays") or []
        arr = max(arrays, key=lambda x: x["size"]) if arrays else None
        text = f"stack buffer overflow in {_site(r['crash_site'])}"
        if arr:
            text += f": a write ran past the local array `{arr['name']}` ({arr['size']} bytes)"
        if write_steps:
            text += f", first at {_site(write_steps[0]['site'])}"
        text += ", over the stack canary; the stack protector aborted on return"
        return done("stack-buffer-overflow", text, write_steps[:1])

    # A1. a Rust panic (aborts via SIGABRT). Check before the glibc assertion
    # path, which also lands on SIGABRT.
    rp = r.get("rust_panic")
    if rp:
        if rp["kind"] == "index-out-of-bounds":
            text = ("Rust panic: index out of bounds -- an index ran past the end of a slice "
                    "or array. Rust printed the exact index, length and source line in its "
                    "`thread '...' panicked at FILE:LINE` message above.")
            return done("index-out-of-bounds", text, [])
        text = ("Rust panic: the program called panic! (an unwrap/expect on None or Err, an "
                "overflow, or an explicit panic). Rust's `thread '...' panicked at FILE:LINE` "
                "message above names the reason and the exact source line.")
        return done("rust-panic", text, [])

    # A2. a failed assertion
    asrt = r.get("assertion")
    if asrt and asrt.get("expr"):
        where = ""
        if asrt.get("file") and asrt.get("line"):
            where = f" at {asrt['file']}:{asrt['line']}"
            if asrt.get("func"):
                where += f" (in {asrt['func']})"
        text = (f"assertion failed: `{asrt['expr']}`{where} -- the program called "
                f"abort() because a condition it relies on did not hold")
        return done("assertion-failed", text, [])

    # A3. integer divide by zero / INT_MIN / -1 (SIGFPE). Only x86 traps these;
    # aarch64 returns a result instead, so this never fires there.
    if r["signal"].get("name") == "SIGFPE":
        text = (f"arithmetic exception at {_site(r['crash_site'])}: an integer "
                f"divide or modulo by zero, or INT_MIN / -1 overflow")
        return done("divide-by-zero", text, [])

    # B. double free seen by the tracker
    for a in r["anomalies"]:
        if a["kind"] == "double-free":
            first = gp.TRACKER.event(a["related"][0])
            allocs = [x for x in gp.TRACKER.allocations if x.alloc is first]
            ev = gp.TRACKER.event(a["seq"])
            steps = _alloc_steps(allocs) + [{
                "order": a["seq"], "kind": "free", "seq": a["seq"], "addr": a["addr"],
                "site": ev.frames[0].to_dict() if ev and ev.frames else None}]
            freed = allocs[0].free if allocs else None
            ct = (r.get("threads") or {}).get("global_num", 0)
            text = (f"double free: 0x{a['addr']:x} was freed at {_fsite(ev.frames if ev else [])} "
                    f"but had already been freed at {_fsite(freed.frames if freed else [])}"
                    + tl.race_note([ev, freed], ct))
            return done("double-free", text, steps)

    # C1. the bad value was read out of freed memory
    for loc in r["suspect_locations"]:
        if not loc["reason"].startswith("holds the bad"):
            continue
        hist = gp.TRACKER.chunk_history(loc["addr"])
        if hist and gp.TRACKER.current(loc["addr"]) is None and hist[-1].free is not None:
            a = hist[-1]
            meta = any(w["allocator"] and w["addr"] == loc["addr"] & ~7 for w in writes)
            src = next((b["source"] for b in r["bad_values"]), "value")
            text = (f"use-after-free: the {src} came from the block allocated at "
                    f"{_fsite(a.alloc.frames)} (offset +{loc['addr'] - a.addr}), read after it was "
                    f"freed at {_fsite(a.free.frames)}"
                    + ("; free() had overwritten it with allocator metadata" if meta else "")
                    + f"; crashed at {_site(r['crash_site'])}"
                    + tl.race_note([a.alloc, a.free], (r.get("threads") or {}).get("global_num", 0)))
            return done("use-after-free", text, _alloc_steps([a]))

    # C2. free() of a pointer malloc never returned
    last = gp.TRACKER.events[-1] if gp.TRACKER.events else None
    for a in r["anomalies"]:
        if a["kind"] != "invalid-free" or last is None or a["seq"] != last.seq:
            continue
        addr = a["addr"]
        inside = [x for x in gp.TRACKER.allocations if x.live and x.addr < addr < x.addr + max(x.size, 1)]
        sp = int(gdb.parse_and_eval("$sp")) & MASK64
        if inside:
            x = inside[-1]
            what = (f"{addr - x.addr} bytes into the {x.size}-byte block allocated at "
                    f"{_fsite(x.alloc.frames)} (free needs 0x{x.addr:x})")
        elif abs(addr - sp) < (8 << 20):
            what = "a stack address, not heap memory"
        else:
            what = "not an address malloc returned"
        text = f"invalid free: free(0x{addr:x}) at {_fsite(last.frames)}: the pointer is {what}"
        return done("invalid-free", text, _alloc_steps(inside[-1:]) if inside else [])

    def overflow_from(w: dict) -> Optional[Tuple[dict, Allocation]]:
        """A pointer in the writing frame points into a block that ends before the write."""
        best = None
        # The write cursor (`*to++ = ...`): a pointer at the written address,
        # already past the end of the block it walked out of. That block is the
        # one ending closest below the write.
        for vp in w.get("via_pointers") or []:
            if not (w["addr"] - 16 <= vp["value"] <= w["addr"] + 16):
                continue
            below = [a for a in gp.TRACKER.allocations if a.size > 0
                     and w["addr"] - 0x100 < a.addr + a.size <= w["addr"] + 8
                     and not a.contains(w["addr"])]
            if below:
                b = max(below, key=lambda a: (a.addr + a.size, a.alloc.seq))
                if not best or b.addr + b.size > best[1].addr + best[1].size:
                    best = (vp, b)
        if best:
            return best
        for vp in w.get("via_pointers") or []:
            for b in gp.TRACKER.history(vp["value"]):
                end = b.addr + b.size
                if end <= w["addr"] < end + 0x1000 and (best is None or end > best[1].addr + best[1].size):
                    best = (vp, b)
        # the writer holds a pointer to a live block that covers the write: it is
        # filling its own block, not overflowing another
        own = [a for vp in w.get("via_pointers") or [] for a in gp.TRACKER.history(vp["value"])
               if a.live and a.addr <= w["addr"] < a.addr + a.size]
        return None if own else best

    def overflow_verdict() -> Optional[Tuple[dict, List[dict]]]:
        meta = [w for w in user_writes
                if any("overwritten" in x["reason"] and (x["addr"] & ~7) == w["addr"]
                       for x in r["suspect_locations"])]
        cands = [(w, overflow_from(w)) for w in user_writes]
        cands = [(w, o) for w, o in cands if o]
        if not meta and not cands:
            return None
        if cands:
            w, (vp, owner) = cands[0]
        else:
            w = meta[0]
            owners = [a for a in gp.TRACKER.allocations if a.addr < w["addr"] and a.live]
            owner = max(owners, key=lambda a: a.addr) if owners else None
            vp = None
        link = any("free-list" in x["reason"] and (x["addr"] & ~7) == w["addr"] for x in r["suspect_locations"])
        into = ("the free-list link of the freed chunk after it (tcache poisoning)" if link
                else "the next chunk's header" if any(m is w for m in meta) else "the next block")
        text = (f"heap overflow: {_site(w['site'])} wrote past the end of "
                + (f"the {owner.size}-byte block from {_fsite(owner.alloc.frames)}" if owner else "a heap block")
                + (f" (through `{vp['name']}`)" if vp else "")
                + f" into {into} (0x{w['addr']:x}, now 0x{w['new']:x}{_ascii(w['new'])})" + abort)
        return done("heap-overflow", text, (_alloc_steps([owner]) if owner else []) + [
            s for s in write_steps if s["addr"] == w["addr"]][:2])

    # C3. the program wrote into a block while it was free (seen by the tracker)
    def while_free(w, a) -> bool:
        if a.free is None or a.free.seq > w["after_seq"]:
            return False
        later = [x for x in gp.TRACKER.chunk_history(w["addr"]) if x.alloc.seq > a.free.seq]
        return not (later and later[0].alloc.seq <= w["after_seq"])

    for w0 in user_writes:
        if overflow_from(w0):
            continue  # an overflow out of the live block before it: rule D/G
        for a in gp.TRACKER.chunk_history(w0["addr"]):
            if not while_free(w0, a):
                continue
            later = [x for x in gp.TRACKER.chunk_history(w0["addr"]) if x.alloc.seq > a.free.seq]
            # a byte-by-byte copy hits the watchpoint several times: show the final value
            w = [x for x in user_writes if x["addr"] == w0["addr"] and while_free(x, a)][-1]
            link = any("free-list" in x["reason"] and (x["addr"] & ~7) == w["addr"]
                       for x in r["suspect_locations"])
            text = (f"use-after-free: {_site(w['site'])} wrote 0x{w['new']:x}{_ascii(w['new'])} into "
                    f"the block at 0x{a.addr:x} (allocated at {_fsite(a.alloc.frames)}) after it was "
                    f"freed at {_fsite(a.free.frames)}")
            if link or (w["addr"] - a.addr) < 16:
                text += (", over its free-list link (tcache poisoning): malloc then handed out the "
                         "block and took the forged link as the next one")
            text += f"; crashed at {_site(r['crash_site'])}" + abort
            steps = _alloc_steps([a] + later[:1]) + [x for x in write_steps if x["addr"] == w["addr"]]
            return done("use-after-free", text, steps)

    # D. crashed inside malloc/free, or user code wrote a chunk header:
    # corrupted allocator state is the cause, whatever pointer died later
    meta_hit = any(any("overwritten" in x["reason"] and (x["addr"] & ~7) == w["addr"]
                       for x in r["suspect_locations"]) for w in user_writes)
    if r.get("crashed_in_allocator") or meta_hit:
        v = overflow_verdict()
        if v:
            return v

    # E. a stale pointer used at the crash line (or handed down by a caller)
    stale = [p for p in r["pointers"] if p["used_at_crash"] and p["status"] in ("dangling", "reused")]
    if not stale and r["signal"]["signo"] in (7, 11) and not _out_of_bounds(r):
        stale = r.get("caller_pointers") or []
    if stale and not r.get("crashed_in_allocator"):
        p = stale[0]
        allocs = gp.TRACKER.history(p["value"])
        # the block the pointer came from: the last one freed before the reuse
        # (older blocks at this address, e.g. stdio buffers, are not the story)
        freed = [a for a in allocs if a.free is not None]
        if freed:
            allocs = allocs[allocs.index(freed[-1]):]
        steps = _alloc_steps(allocs) + [x for x in write_steps if any(a.contains(x["addr"]) for a in allocs)]
        first = allocs[0]
        held = f" in {_site(p['frame'])}" if p.get("frame") else ""
        parts = [f"use-after-free: `{p['name']}`{held} points to memory allocated at "
                 f"{_fsite(first.alloc.frames)}"]
        if first.free:
            verb = "moved away by realloc" if first.free.kind == "realloc" else "freed"
            parts.append(f"{verb} at {_fsite(first.free.frames)}")
        if p["status"] == "reused":
            reuse = gp.TRACKER.event(p["reused_by"])
            parts.append(f"then reallocated at {_fsite(reuse.frames if reuse else [])}")
        w = next((x for x in reversed(steps) if x["kind"] == "write"), None)
        if w:
            parts.append(f"overwritten with 0x{w['new']:x}{_ascii(w['new'])} at {_site(w['site'])}")
        if p.get("frame"):
            parts.append(f"and the program crashed on it in {_site(r['crash_site'])}")
        else:
            parts.append(f"and used at {_site(r['crash_site'])}")
        return done("use-after-free", ", ".join(parts), steps, pointer=p["name"])

    # F. a write through a stale pointer corrupted a live object
    for w in user_writes:
        for vp in w.get("via_pointers") or []:
            hist = gp.TRACKER.history(vp["value"])
            if len(hist) < 2 or not any(not a.live for a in hist[:-1]):
                continue
            cur = hist[-1]
            if not cur.contains(w["addr"]) or vp["value"] != hist[0].addr:
                continue
            writer = (w["site"] or {}).get("func")
            if writer and any(f.func == writer for f in cur.alloc.frames):
                continue  # the new owner writing its own memory
            old = hist[0]
            text = (f"use-after-free: {_site(w['site'])} wrote 0x{w['new']:x}{_ascii(w['new'])} "
                    f"through `{vp['name']}`, which points to the block allocated at "
                    f"{_fsite(old.alloc.frames)} and freed at {_fsite(old.free.frames if old.free else [])}; "
                    f"that memory now belongs to the block from {_fsite(cur.alloc.frames)}, "
                    f"used at {_site(r['crash_site'])}")
            return done("use-after-free", text, _alloc_steps(hist) + [
                x for x in write_steps if x["addr"] == w["addr"]], pointer=vp["name"])

    # G. heap overflow outside the allocator
    v = overflow_verdict()
    if v:
        return v

    # G2. a function pointer outside the heap was overwritten (stripped and static
    # binaries land here): name the instruction that wrote it
    call = r.get("indirect_call") or {}
    if call.get("slot") is not None:
        slot = call["slot"]
        mine = [w for w in writes if w["addr"] == slot & ~7]
        where = section_of(slot) or "memory"
        pc = call.get("target") or r["pc"]  # the wild value, not the faulting call insn
        text = (f"the program called a function pointer at 0x{slot:x} ({where}) from "
                f"0x{call['call_site']:x}, but it held 0x{pc:x}")
        steps = []
        if mine:
            first, last = mine[0], mine[-1]
            def at(w):
                i = w.get("insn")
                return (f"0x{i['addr']:x} `{' '.join(i['asm'].split())}`" if i
                        else _site(w["site"]))
            if len(mine) > 1:
                text += f"; it was set to 0x{first['new']:x} at {at(first)}"
            culprits = {(w.get("insn") or {}).get("addr") for w in mine[1:]} or {None}
            text += (f"; then overwritten {len(mine) - 1} time(s), last at {at(last)}"
                     if len(mine) > 1 else f"; it was written at {at(last)}")
            if len(culprits) == 1 and len(mine) > 2:
                text += " (every overwrite comes from that one instruction)"
            if (last["new"] or 0) & MASK56 != pc & MASK56:  # AArch64 TBI drops the top byte
                text += (f". The values differ between runs (the program uses random data"
                         f" or the input changed), the writer does not")
            for w in (mine[:1] + mine[-1:]) if len(mine) > 1 else mine:
                i = w.get("insn") or {}
                site = dict(w["site"] or {})
                if not site.get("func") and i:  # stripped: name the instruction instead
                    site = {"pc": i["addr"], "func": " ".join(i["asm"].split()[:2]), "file": None}
                steps.append({"order": w["after_seq"] + 0.5, "kind": "write", "addr": w["addr"],
                              "old": w["old"], "new": w["new"], "via": w["via"], "site": site})
        if not (crash.get("site") or {}).get("func"):
            crash["site"] = {"pc": call["call_site"], "func": " ".join(call["insn"].split()[:2]),
                             "file": None}
        elif (r.get("rerun") or {}).get("error"):
            text += f" (could not re-run to find the writer: {r['rerun']['error']})"
        return done("control-flow-hijack", text, steps, slot=slot)

    # G2b. ASan fills new heap blocks with 0xbe: a crash on that pattern read a
    # field nobody set after malloc
    fill = next((b for b in r["bad_values"] if b["value"] & 0xFFFFFFFFFFFF == 0xBEBEBEBEBEBE), None)
    if fill is None and (r["signal"].get("fault_addr") or 0) & 0xFFFFFFFFFFFF == 0xBEBEBEBEBEBE:
        fill = {"value": r["signal"]["fault_addr"], "source": "fault address"}
    if fill is None:
        # x86-64 dereferencing 0xbebe... (non-canonical) faults with si_addr 0, so
        # the fill shows only in the register the access went through, not the fault
        # address. 0xbebebebebebe is a 48-bit pattern: a register match is decisive.
        for cand in ([r.get("null_operand")] if r.get("null_operand") else []) + r["pointers"]:
            if (cand.get("value") or 0) & 0xFFFFFFFFFFFF == 0xBEBEBEBEBEBE:
                nm = cand.get("name") or cand.get("expr")
                fill = {"value": cand["value"], "source": f"`{nm}`" if nm else "a pointer"}
                break
    if fill is None and r["signal"].get("signo") in (7, 11):
        try:
            frame = gdb.newest_frame()
            for reg in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp",
                        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"):
                try:
                    rv = int(frame.read_register(reg)) & MASK64
                except (gdb.error, ValueError):
                    continue
                if rv & 0xFFFFFFFFFFFF == 0xBEBEBEBEBEBE:
                    fill = {"value": rv, "source": "a register"}
                    break
        except gdb.error:
            pass
    if fill is not None:
        held = [p for p in r["pointers"] if p["value"] & 0xFFFFFFFFFFFF == 0xBEBEBEBEBEBE]
        what = f"`{held[0]['name']}`" if held else f"the {fill['source']}"
        text = (f"uninitialized memory: {what} is 0x{fill['value']:x}, AddressSanitizer's fill "
                f"pattern for new heap blocks: it was never set after malloc; crashed at "
                f"{_site(r['crash_site'])}")
        return done("uninitialized", text, [])

    # G3. a return to a value that is not code: a saved return address was overwritten
    ret = r.get("return_hijack")
    if ret:
        pc = ret["value"]
        ctl = xp.controlled(pc)
        text = (f"the program returned to 0x{pc:x}, which is not code: the saved return address "
                f"at 0x{ret['slot']:x} on the stack was overwritten")
        if ctl:
            text += f" with {ctl}"
        if ret.get("run_start") is not None:
            text += (f"; the overwriting data starts {ret['slot'] - ret['run_start']} bytes before it "
                     f"(0x{ret['run_start']:x}): a stack buffer overflow without a canary")
        return done("control-flow-hijack", text, [], slot=ret["slot"])

    # H. no allocation history (the instant `why`, or a core dump): read the heap as it is
    if h is not None and not gp.TRACKER.events:
        v = _verdict_from_memory(r, h)
        if v is not None:
            return done(v["kind"], v["text"], [])

    # K. a function's address used as a pointer to data (type confusion)
    cd = r.get("code_as_data")
    if cd:
        fn = f"{cd['func']} (0x{cd['func_addr']:x})"
        hold = cd.get("holder")
        if hold:
            text = (f"type confusion: `{hold['name']}` in {_site(hold['frame'])} refers to "
                    f"the function {fn}, but the program used it as a data structure")
        else:
            text = (f"type confusion: a pointer to the function {fn} was used as a "
                    f"data structure")
        if cd["source"] == "fault address":
            text += f"; the access at 0x{cd['value']:x} is {cd['offset']} bytes into its code"
        else:
            text += (f"; the bad {cd['source']} 0x{cd['value']:x} is machine code from "
                     f"{cd['func']}+{cd['offset']}")
        if not hold or _site(hold["frame"]) != _site(r["crash_site"]):
            text += f"; crashed at {_site(r['crash_site'])}"
        return done("type-confusion", text, [], pointer=(hold or {}).get("name"))

    # L. a field nobody set since malloc (the crash reads uninitialized memory)
    un = r.get("uninit")
    if un and not un["written"] and un["same_crash"]:
        no = r.get("null_operand") or {}
        held = "0 (NULL)" if no.get("value") == 0 else f"0x{no.get('value', 0):x}"
        text = (f"uninitialized memory: `{un['expr']}` was never set after its block was "
                f"allocated at {_site(un['alloc_site'])} ({un['size']} bytes, malloc leaves "
                f"it as it finds it); it held {held} when {_site(r['crash_site'])} used it")
        return done("uninitialized", text, [{
            "order": un["alloc_seq"], "kind": "malloc", "seq": un["alloc_seq"],
            "addr": un["addr"] - un["offset"], "size": un["size"], "site": un["alloc_site"]}],
            pointer=un["expr"])

    # I. null pointer (a null or near-null base, even when a big field or array
    # offset carries the fault address a page or more past the first page)
    fa = r["signal"].get("fault_addr", r.get("fault_addr_guess"))
    no = r.get("null_operand")
    if (r["signal"]["signo"] in (7, 11)
            and ((fa is not None and fa < 0x1000) or (no and no["value"] < 0x1000))):
        nulls = [p["name"] for p in r["pointers"] if p["used_at_crash"] and p["value"] == 0]
        small = ([p for p in r["pointers"] if p["used_at_crash"] and 0 < p["value"] <= fa < p["value"] + 0x1000]
                 if fa is not None else [])
        if no:
            who = (f": `{no['expr']}` is NULL" if no["value"] == 0
                   else f": `{no['expr']}` is 0x{no['value']:x}, not a valid pointer")
            if no.get("index"):
                who += f" (indexed with `{no['index'][0]}` = {no['index'][1]})"
        elif nulls:
            who = f" (`{nulls[0]}` is NULL)"
        elif small:
            who = f": `{small[0]['name']}` is 0x{small[0]['value']:x}, not a valid pointer"
        else:
            who = ""
        # a NULL/low pointer can be an array member whose length member proves
        # the index is out of range (the array was never allocated, size 0)
        sa = _struct_array_oob(r)
        if sa:
            return done("out-of-bounds", sa[0], sa[1])
        return done("null-deref", f"null pointer dereference at {_site(r['crash_site'])}{who}", [])

    # J. a pointer far outside the block it came from (bad index or offset)
    if r["signal"]["signo"] in (7, 11):
        oob = _out_of_bounds(r)
        if oob:
            return done("out-of-bounds", oob[0], oob[1])
        sa = _struct_array_oob(r)
        if sa:
            return done("out-of-bounds", sa[0], sa[1])
        io = r.get("indexed_oob")
        if io:
            where = f"{io['dist']:#x} bytes {'before' if io['before'] else 'past'}"
            ix = io.get("index")
            idx = (f" with `{ix[0]}` = {ix[1]}"
                   if ix and not re.fullmatch(r"-?\d+|0[xX][0-9a-fA-F]+", ix[0]) else "")
            text = (f"out of bounds: `{io['expr']}`{idx} is {where} `{io['base']}` "
                    f"(0x{io['base_value']:x}), far outside the object it points to")
            return done("out-of-bounds", text, [])

    # M. crashed inside free() itself, with no overflow or stale-pointer story:
    # the pointer handed to free is not a valid heap block, so free walked a
    # bogus chunk header and faulted (a free of a non-heap or interior pointer,
    # e.g. a delete/delete[] mismatch, or a second free of an already-gone one)
    if r.get("free_path") and r["signal"]["signo"] in (7, 11) and not r["abort_message"]:
        text = (f"invalid free: free() called from {_site(r['crash_site'])} faulted inside glibc "
                f"while reading the chunk header, so the pointer it was given is not a valid heap "
                f"block -- a free of a non-heap or interior pointer (such as a delete/delete[] "
                f"mismatch), or a pointer already freed")
        return done("invalid-free", text, write_steps)

    text = f"{r['signal']['name']} at {_site(r['crash_site'])}"
    if r["abort_message"]:
        text += f": glibc aborted with \"{r['abort_message']}\""
    if user_writes:
        text += f"; last write to a suspect location at {_site(user_writes[-1]['site'])}"
    return done("unknown", text, write_steps)


def _data_owner(h: heapmod.Heap, addr: int) -> Optional[heapmod.Chunk]:
    """The chunk whose user data covers addr (usable size runs 8 bytes into the next header)."""
    for c in h.chunks:
        if c.user <= addr < c.addr + c.size + 8 and not c.is_top:
            return c
    return None


def _free_chunk(h: heapmod.Heap, addr: int) -> Optional[heapmod.Chunk]:
    """The free chunk (in a bin, or marked free) whose user data covers addr."""
    c = _data_owner(h, addr)
    if c is None or c.state != "free":
        return None
    # With the arena read, a free chunk sits in some bin; one that is only
    # marked free by its neighbour's PREV_INUSE bit means a corrupted header.
    if h.arena_parsed and not c.bins:
        return None
    return c


def _where_free(c: heapmod.Chunk) -> str:
    return f"in {c.bins[0]}" if c.bins else "marked free by the next chunk's header"


def _freed_operand(r: dict) -> Optional[Tuple[str, int]]:
    """The argument of the free() call on the crash line: `free(p->buf)`."""
    m = re.search(r"\b(?:free|delete(?:\s*\[\s*\])?)\s*\(?\s*([^;()]+?)\s*\)?\s*;", r.get("crash_line") or "")
    if not m:
        return None
    expr = m.group(1)
    try:
        frame = gdb.newest_frame()
        while frame is not None and not is_user(frame):
            frame = frame.older()
        if frame is None:
            return None
        old = gdb.selected_frame()
        frame.select()
        try:
            v = int(gdb.parse_and_eval(expr)) & MASK64
        finally:
            old.select()
    except (gdb.error, RuntimeError):
        return None
    return expr, v


def _used_pointers(r: dict, callers: int = 4):
    """(pointer, " in SITE" or "") used on the crash line, then on the current
    line of each caller (a function handed freed memory down)."""
    for p in r["pointers"]:
        if p["used_at_crash"]:
            yield p, ""
    try:
        f = gdb.newest_frame()
        while f is not None and not is_user(f):
            f = f.older()
        for _ in range(callers):
            f = f.older() if f is not None else None
            if f is None or not is_user(f):
                return
            for p in pointer_locals(f):
                if p["used_at_crash"]:
                    yield p, f" in {_site(frame_of(f).to_dict())}"
    except gdb.error:
        return


def assertion_info(frames: List["gdb.Frame"]) -> Optional[dict]:
    """A failed assert(): the expression, file, line and function, read from
    __assert_fail's arguments, or parsed from glibc's abort message."""
    for f in frames:
        if (f.name() or "") in ("__assert_fail", "__assert_fail_base",
                                "__assert", "__assert_perror_fail"):
            d: dict = {}
            for key, var in (("expr", "assertion"), ("file", "file"),
                             ("func", "function")):
                try:
                    d[key] = f.read_var(var).string()
                except Exception:
                    d[key] = None
            try:
                d["line"] = int(f.read_var("line"))
            except Exception:
                d["line"] = None
            if d.get("expr"):
                return d
            break
    msg = abort_message(frames) or ""
    m = re.search(r"([^:\s]+):(\d+): (\w+): Assertion `(.+)' failed", msg)
    if m:
        return {"file": m.group(1), "line": int(m.group(2)),
                "func": m.group(3), "expr": m.group(4)}
    return None


def _verdict_from_memory(r: dict, h: heapmod.Heap) -> Optional[dict]:
    from whydbg import rewind
    if rewind.active():
        live_hint = (" `why rewind` walks the recorded run back to the exact writes "
                     "that corrupted it -- no re-run.")
    elif gp.can_restart() and gp.is_live():
        live_hint = (" `why trace` re-runs it to find where it was allocated, freed and "
                     "overwritten; for a re-run-free answer, `why record on` then reproduce "
                     "and `why rewind`.")
    else:
        live_hint = ""
    site = _site(r["crash_site"])
    msg = r["abort_message"] or ""
    # Corrupted chunk header: the chunk just before it overflowed.
    for i in r["heap_issues"]:
        if "corrupt chunk size" not in i["message"]:
            continue
        prev = [c for c in h.chunks if c.addr + c.size == i["addr"]]
        raw = int(i["message"].rsplit(" ", 1)[-1], 16)
        text = (f"heap overflow: the size field of the chunk at 0x{i['addr']:x} holds "
                f"0x{raw:x}{_ascii(raw)}")
        if prev:
            p = prev[0]
            text += (f", written past the end of the block at 0x{p.user:x} "
                     f"({p.size - 8} usable bytes) just before it")
        if r["abort_message"]:
            text += f"; glibc then aborted: \"{r['abort_message']}\""
        return {"kind": "heap-overflow", "text": text + "." + live_hint}
    # free() of a value free() itself wrote into a freed chunk: the pointer was
    # read out of freed memory (the tcache `key`, or a free-list link)
    fo = _freed_operand(r) if ("free" in msg or "double free" in msg) else None
    tc = h.chunks[0] if h.chunks and h.layout.tcache and h.chunks[0].size == h.layout.tcache_chunk_size else None
    if fo and tc is not None and fo[1] == tc.user:
        return {"kind": "use-after-free",
                "text": f"use-after-free: {site} frees `{fo[0]}` = 0x{fo[1]:x}, the address of glibc's "
                        f"tcache, which free() writes into every freed chunk as its `key`: `{fo[0]}` "
                        f"was read out of a block that was already freed; glibc aborted: \"{msg}\"."
                        + live_hint}
    # A free list that leaves the heap: its link was overwritten (tcache poisoning)
    xp.set_fastbin_heads(gp.LAST_ARENA)
    for prim in xp.heap_primitives(gp._read, h, _name_addr):
        if prim["kind"] != "poisoned":
            continue
        link = xp.find_link(gp._read, h, prim["target"])
        if link is None:
            if prim.get("chunk") is None:  # the head itself: the link was handed out already
                t = prim["target"]
                text = (f"free-list corruption: {prim['list']}'s head is 0x{t:x}{_ascii(t)}, not a heap "
                        f"chunk: the free-list link of a freed chunk was overwritten (a write after "
                        f"free, or an overflow into it), malloc handed that chunk out and took the "
                        f"forged link as the next block (tcache poisoning)")
                if msg:
                    text += f"; glibc aborted: \"{msg}\""
                elif r.get("crashed_in_allocator"):
                    text += f"; malloc crashed following it"
                return {"kind": "memory-corruption", "text": text + "." + live_hint}
            continue
        pos, raw = link
        owner = next((c for c in h.chunks if c.contains(pos)), None)
        src = xp.overflow_source(gp._read, h, pos)
        at = (f"the first qword of the freed block at 0x{owner.user:x}" if pos == owner.user
              else f"0x{pos:x} (in the block at 0x{owner.user:x})")
        text = (f"free-list corruption: {prim['list']} leads to 0x{prim['target']:x}, because the link "
                f"in {at} holds 0x{raw:x}{_ascii(raw)}")
        if src is not None:
            text += (f", written past the end of the block at 0x{src.user:x} ({src.size - 8} usable "
                     f"bytes) just before it, {pos - src.user} bytes from its start: a heap overflow "
                     f"over a freed chunk ("
                     + ("a fastbin attack" if prim["list"].startswith("fastbin") else "tcache poisoning") + ")")
            kind = "heap-overflow"
        else:
            text += ": something wrote into the chunk while it was free (use-after-free or overflow)"
            kind = "memory-corruption"
        if msg:
            text += f"; glibc aborted: \"{msg}\""
        return {"kind": kind, "text": text + "." + live_hint}
    # glibc's own checks name the bug
    if "double free detected" in msg or "(fasttop)" in msg:
        fo = _freed_operand(r)
        what = f"`{fo[0]}` (0x{fo[1]:x})" if fo else "a pointer"
        c = _data_owner(h, fo[1]) if fo else None
        where = f"; its chunk is already {_where_free(c)}" if c is not None and c.state == "free" else ""
        return {"kind": "double-free",
                "text": f"double free: {site} frees {what} a second time{where}; glibc aborted: \"{msg}\"."
                        + live_hint}
    # glibc rejects a free() whose pointer is not a valid heap chunk. The exact
    # wording depends on which internal check tripped and on the build: a stack
    # address is "free(): invalid pointer" on one platform but "double free or
    # corruption (out)" on another, so decide from the freed pointer, not the words.
    free_corruption = ("invalid pointer" in msg or "corruption (out)" in msg
                       or "corruption (!prev)" in msg or "invalid size" in msg
                       or "invalid next size" in msg)
    if free_corruption:
        fo = _freed_operand(r)
        what, bad = "the pointer is not a block malloc returned", True
        if fo:
            expr, v = fo
            sp = int(gdb.parse_and_eval("$sp")) & MASK64
            inside = _data_owner(h, v)
            if abs(v - sp) < (8 << 20):
                what = f"`{expr}` = 0x{v:x} is a stack address, not heap memory"
            elif inside is not None and v == inside.user:
                bad = False  # a valid chunk head: this corruption is a different bug
            elif inside is not None:
                what = (f"`{expr}` = 0x{v:x} is {v - inside.user} bytes into the block at "
                        f"0x{inside.user:x} (free needs 0x{inside.user:x})")
            else:
                what = f"`{expr}` = 0x{v:x} is not an address malloc returned"
        if bad:
            return {"kind": "invalid-free",
                    "text": f"invalid free at {site}: {what}; glibc aborted: \"{msg}\"."}
    # A pointer the crash used points into a chunk that is free now
    for p, held in _used_pointers(r):
        c = _free_chunk(h, p["value"])
        if c is not None:
            return {"kind": "use-after-free",
                    "text": f"use-after-free: `{p['name']}`{held} points into the {c.size - 8}-byte block at "
                            f"0x{c.user:x}, which is free ({_where_free(c)}), and {site} used it."
                            + live_hint}
    # The bad value was read out of a free chunk (free() put a list pointer there)
    for loc in r["suspect_locations"]:
        if not loc["reason"].startswith("holds the bad"):
            continue
        c = _free_chunk(h, loc["addr"])
        if c is None:
            continue
        bad = next((b for b in r["bad_values"]), None)
        src = bad["source"] if bad else "bad value"
        meta = " (free() stored its list pointer there)" if loc["addr"] - c.user < 16 else ""
        return {"kind": "use-after-free",
                "text": f"use-after-free: the {src} 0x{bad['value'] if bad else 0:x} was read from offset "
                        f"+{loc['addr'] - c.user} of the block at 0x{c.user:x}, which is free "
                        f"({_where_free(c)}){meta}; crashed at {site}." + live_hint}
    # Bad value stored inside a heap block that a pointer used at the crash points to.
    for loc in r["suspect_locations"]:
        c = _data_owner(h, loc["addr"])
        if c is None:
            continue
        users = [p for p in r["pointers"] if p["used_at_crash"] and c.user <= p["value"] < c.addr + c.size + 8]
        bad = next((b for b in r["bad_values"]), None)
        who = f"`{users[0]['name']}`" if users else "a pointer"
        val = f"0x{bad['value']:x}" if bad else "a bad value"
        raw = struct.unpack("<Q", gp._read(loc["addr"] & ~7, 8))[0]
        text = (f"corrupted object: {who} points to the block at 0x{c.user:x}, whose "
                f"offset +{loc['addr'] - c.user} holds 0x{raw:x}{_ascii(raw)}; the crash used it as "
                f"{bad['source'] if bad else 'a pointer'} ({val}). The block was overwritten after the "
                f"object was set up: likely use-after-free (the block was reused) or an overflow.")
        return {"kind": "memory-corruption", "text": text + live_hint}
    return None


def _agent_installed() -> bool:
    import shutil
    return any(shutil.which(a) for a in ("claude", "codex"))


def crash_hint() -> str:
    """Printed when the program crashes: the instant verdict, from the stopped
    process alone (nothing is re-run)."""
    sig = signal_info()
    name = sig.get("name", "crash")
    try:
        r = explain_crash(rerun=False)
    except Exception:
        r = None
    trace = ("`why trace` re-runs to find the bad write" if gp.can_restart()
             else "`why tui` browses it")
    tail = (f"{gp.DIM}whydbg ▸ `why` explains · {trace}"
            + (" · `why tui` browses it" if gp.can_restart() else "")
            + (" · `why ask` asks Claude/Codex" if _agent_installed() else "") + gp.RESET)
    if not r or r["verdict"]["kind"] == "unknown":
        return (f"{gp.DIM}whydbg ▸ {name}: no verdict from memory alone; "
                f"`why trace` re-runs it to find out{gp.RESET}")
    v = r["verdict"]
    title = KIND_TITLE.get(v["kind"], v["kind"]).upper()
    body = tl.verdict_body(v)
    width = _width() - 4
    if len(body) > width:
        body = body[: width - 1] + "…"
    return f"{gp.RED}{gp.BOLD}✖ {title}{gp.RESET}  {body}\n{tail}"


KIND_TITLE = tl.KIND_TITLE


def _width() -> int:
    try:
        w = int(gdb.parameter("width") or 0)
    except Exception:
        w = 0
    if w <= 0 or w > 1000:
        w = shutil.get_terminal_size((100, 24)).columns
    return max(60, min(w, 110))


def _source_context(site: Optional[dict], before: int = 2) -> List[Tuple[int, str]]:
    if not site or not site.get("file") or not site.get("line"):
        return []
    path = site["file"]
    if not os.path.exists(path):
        try:
            sal = gdb.decode_line(f"{path}:{site['line']}")[1][0]
            path = sal.symtab.fullname()
        except Exception:
            return []
    try:
        with open(path, errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return []
    n = site["line"]
    return [(k, lines[k - 1]) for k in range(max(1, n - before), n + 1) if k <= len(lines)]


def _story(r: dict) -> List[dict]:
    return tl.story(r["chain"])


def _value(v: Optional[int]) -> str:
    return tl.value_str(v)


def _highlight(line: str) -> str:
    """Colour a verdict line: `names` cyan, "text" yellow, (file:line) dim."""
    C = gp
    line = re.sub(r"`([^`]+)`", lambda m: f"{C.BOLD}{C.CYAN}{m.group(1)}{C.RESET}", line)
    line = re.sub(r'\("([^"]*)"\)|"([^"]*)"',
                  lambda m: f'{C.YELLOW}"{m.group(1) if m.group(1) is not None else m.group(2)}"{C.RESET}', line)
    line = re.sub(r"\(([\w./+-]+:\d+)\)", lambda m: f"{C.DIM}({m.group(1)}){C.RESET}", line)
    return line


def format_report(r: dict, footer: bool = True) -> str:
    C = gp
    v = r["verdict"]
    width = _width()
    bad = v["kind"] != "unknown"
    tint = C.RED if bad else C.YELLOW
    sig = r["signal"]["name"]
    title = KIND_TITLE.get(v["kind"], v["kind"])

    out = [""]
    head = f" {'✖' if bad else '?'} {title.upper()} "
    how = {"instant": "from memory", "traced": "traced", "asan": "ASan"}.get(r.get("mode", ""), "")
    thr = r.get("threads") or {}
    tname = f" {thr['name']}" if thr.get("name") else ""
    tsuf = f" · thread {thr['num']}/{thr['total']}{tname}" if thr.get("total") else ""
    tail = (f" {sig} · {how}{tsuf} " if how and how != "ASan" else f" {sig}{tsuf} ")
    out.append(f"{tint}{C.BOLD}{head}{C.RESET}{C.DIM}{'─' * max(2, width - len(head) - len(tail))}{C.RESET}"
               f"{tint}{tail}{C.RESET}")

    # what the verdict says, minus the "kind:" prefix, wrapped
    body = tl.verdict_body(v)
    out.append("")
    for line in textwrap.wrap(body, width - 4):
        out.append(f"   {_highlight(line)}")

    # the line to look at, with a little context: for corruption, the bad
    # write (the crash comes later, somewhere else); otherwise the crash
    site = r.get("crash_site")
    label = ""
    if v["kind"] in ("heap-overflow", "stack-buffer-overflow", "control-flow-hijack"):
        writes = [st for st in r.get("chain") or [] if st["kind"] == "write"
                  and (st.get("site") or {}).get("file") and (st.get("site") or {}).get("line")]
        if writes and _source_context(writes[-1]["site"]):
            site, label = writes[-1]["site"], "the bad write: "
    ctx = _source_context(site)
    if ctx:
        out.append("")
        out.append(f"   {C.DIM}{label}{_site(site)}{C.RESET}")
        nw = len(str(ctx[-1][0]))
        for n, text in ctx:
            here = n == site["line"]
            mark = f"{tint}▶{C.RESET}" if here else " "
            num = f"{tint}{C.BOLD}{n:>{nw}}{C.RESET}" if here else f"{C.DIM}{n:>{nw}}{C.RESET}"
            code = f"{C.BOLD}{text.rstrip()}{C.RESET}" if here else f"{C.DIM}{text.rstrip()}{C.RESET}"
            out.append(f"   {mark} {num} {C.DIM}│{C.RESET} {code[:width + 20]}")
        crash_site = r.get("crash_site")
        if label and crash_site and crash_site is not site:
            text = f"crashed later in {_site(crash_site)}"
            line = (r.get("crash_line") or "").strip()
            room = width - 6 - len(text)
            if line and room > 12:
                text += ": " + (line if len(line) <= room else line[:room - 1] + "…")
            out.append(f"   {C.DIM}{text}{C.RESET}")

    # The locals and arguments where the crash is, rendered as `print` would --
    # so the user reads t.name = "hello" instead of typing `p` for each one, and
    # a std::string/vector shows its contents when the printers are loaded.
    if r.get("mode", "instant") != "asan" and v["kind"] not in ("rust-panic", "index-out-of-bounds"):
        try:
            locals_rows, raw_stl = crash_frame_locals()
        except Exception:
            locals_rows, raw_stl = [], False
        if locals_rows:
            out.append("")
            out.append(f"   {C.DIM}at the crash:{C.RESET}")
            nw = max(len(n) for n, _, _, _ in locals_rows)
            for name, _t, val, is_arg in locals_rows:
                tag = f"{C.DIM}arg{C.RESET} " if is_arg else "    "
                out.append(f"   {tag}{C.BOLD}{name:<{nw}}{C.RESET} = {_highlight(val)}")
            if raw_stl:
                out.append(f"   {C.YELLOW}note:{C.RESET} {C.DIM}std:: values show as raw structs; "
                           f"turn on the pretty-printers with `set auto-load safe-path /`.{C.RESET}")

    # Controlled aborts are not memory-safety bugs; an exploitability rating is
    # noise for them.
    _NO_EXPLOIT = {"assertion-failed", "stack-exhaustion", "divide-by-zero",
                   "rust-panic", "index-out-of-bounds"}
    ex = r.get("exploit") or {}
    if ex.get("rating") and bad and v["kind"] not in _NO_EXPLOIT:
        colors = {"EXPLOITABLE": C.RED + C.BOLD, "LIKELY": C.RED, "POSSIBLE": C.YELLOW}
        out.append("")
        out.append(f"   {C.BOLD}Exploitability{C.RESET}  {colors.get(ex['rating'], C.DIM)}{ex['rating']}{C.RESET}"
                   f"  {C.DIM}{ex['reason']}{C.RESET}")
        for line in ex.get("lines", [])[:6]:
            wrapped = textwrap.wrap(line, width - 8)
            for k, part in enumerate(wrapped):
                out.append(f"   {'▸' if k == 0 else ' '} {_highlight(part)}")
        tags = []
        if r.get("signature"):
            tags.append(f"signature {r['signature']}")
        if ex.get("checksec"):
            tags.append(xp.checksec_text(ex["checksec"]))
        if ex.get("glibc"):
            tags.append(ex["glibc"])
        if tags:
            out.append(f"   {C.DIM}{' · '.join(tags)}{C.RESET}")

    story = _story(r)
    if len(story) > 1:
        out.append("")
        out.append(f"   {C.BOLD}How it got here{C.RESET}")
        rows = []
        for st in story:
            k = st["kind"]
            if k == "write":
                at = f"0x{st['addr']:x}"
                spans = [("block", b["addr"], b["size"]) for b in story if b.get("size") is not None]
                spans += [(f"`{x['name']}`", x["addr"], x["size"]) for x in r.get("stack_arrays") or []]
                for name, base, size in spans:
                    off = st["addr"] - base
                    if 0 <= off < max(size, 1):
                        at = f"{name}+0x{off:x}"
                        break
                    if 0 <= off - size < 64:
                        at = f"{name}+0x{off:x}, past end"
                        break
                what = f"{_value(st['new'])} → {at}"
            elif k == "crash":
                what = st["signal"]
            elif st.get("size") is None:
                what = f"{k}(0x{st['addr']:x})"
            else:
                what = f"{k}({st['size']}) → 0x{st['addr']:x}"
            sdict = st.get("site") or {}
            where = sdict.get("func") or "??"
            loc = (f"{os.path.basename(sdict['file'])}:{sdict['line']}" if sdict.get("file")
                   else (f"0x{sdict['pc']:x}" if sdict.get("pc") else ""))
            seq = f"#{st['seq']}" if st.get("seq") is not None else ""
            rows.append((st, seq, st["label"], what, where, loc))
        w_what = min(max(len(x[3]) for x in rows), 34)
        w_where = min(max(len(x[4]) for x in rows), 22)
        colors = {"allocated": C.GREEN, "reused": C.MAGENTA, "freed": C.YELLOW,
                  "moved": C.YELLOW, "wrote": C.CYAN, "crashed": tint}
        prev_seq = None
        total = len(gp.TRACKER.events)
        for i, (st, seq, label, what, where, loc) in enumerate(rows):
            last = i == len(rows) - 1
            at = st.get("seq") if st.get("seq") is not None else (total + 1 if last else None)
            if at is not None:
                if prev_seq is not None and at - prev_seq > 1:
                    gap = at - prev_seq - 1
                    out.append(f"   {C.DIM}┆   {gap} more heap event{'s' if gap > 1 else ''}{C.RESET}")
                prev_seq = at
            dot = f"{tint}✖{C.RESET}" if last else f"{colors.get(label, '')}●{C.RESET}"
            what = what if len(what) <= w_what else what[: w_what - 1] + "…"
            out.append(f"   {dot} {colors.get(label, '')}{label:<10}{C.RESET} "
                       f"{what:<{w_what}}  {where:<{w_where}}  {C.DIM}{loc:<16} {seq}{C.RESET}")
    rr = r.get("rerun")
    if rr is not None and not rr.get("ok"):
        out.append("")
        out.append(f"   {C.YELLOW}note:{C.RESET} {rr.get('error')}")
    site = r.get("crash_site") or {}
    if r.get("signal") and site and not site.get("file") and not site.get("line"):
        # The crashing binary has no debug info: whydbg still named the bug from
        # registers and memory, but file:line, the function name and locals are
        # out of reach. Say so and how to get them, instead of leaving the user
        # staring at `?? ()`.
        out.append("")
        out.append(f"   {C.YELLOW}no debug symbols:{C.RESET} named from registers and memory alone. "
                   f"For file:line,")
        out.append(f"   {C.DIM}the function and locals: build with -g, install the binary's debuginfo "
                   f"package,{C.RESET}")
        out.append(f"   {C.DIM}or `set debuginfod enabled on`. Remote target: set sysroot and "
                   f"solib-search-path.{C.RESET}")
    if footer:
        out.append("")
        out.append(f"   {C.DIM}why tui: browse the heap over time  ·  why report out.html: share it{C.RESET}")
    return "\n".join(out)


def _guard_access_site() -> Optional[dict]:
    """The nearest program (non-system) frame when the guard caught an access."""
    try:
        f = gdb.newest_frame()
    except gdb.error:
        return None
    while f is not None and gp.is_system_frame(f):
        f = f.older()
    if f is None:
        return None
    sal = f.find_sal()
    return {"func": f.name(),
            "file": sal.symtab.filename if sal and sal.symtab else None,
            "line": sal.line if sal else None,
            "pc": f.pc()}


def format_guard(hit: dict) -> str:
    """Render what `why guard` caught: a use-after-free or heap overflow at the
    moment of the bad access, before any crash."""
    C = gp
    width = _width()
    is_uaf = hit.get("kind") == "uaf"
    title = "USE AFTER FREE" if is_uaf else "HEAP BUFFER OVERFLOW"
    head = f" \u2716 {title} "
    tail = " guard \u00b7 caught live, before the crash "
    dash = "\u2500" * max(2, width - len(head) - len(tail))
    out = ["",
           f"{C.RED}{C.BOLD}{head}{C.RESET}{C.DIM}{dash}{C.RESET}{C.RED}{tail}{C.RESET}",
           ""]

    if is_uaf:
        sz = hit.get("size")
        szs = f"{sz}-byte " if sz else ""
        body = (f"the program just touched 0x{hit['addr']:x}, inside a {szs}block that it "
                f"had already freed")
        if hit.get("alloc_site"):
            body += f"; the block was allocated at {hit['alloc_site']}"
        if hit.get("free_site"):
            body += f" and freed at {hit['free_site']}"
        body += ". This is a use-after-free, caught at the access -- not at a crash that might come later or never."
    else:
        base, sz = hit.get("base"), hit.get("size")
        past = hit["addr"] - base if base is not None else None
        body = (f"the program just wrote at 0x{hit['addr']:x}, "
                + (f"{past} bytes " if past is not None else "")
                + f"past the end of a {sz}-byte block. This is a heap overflow, caught at "
                f"the write -- before it corrupts the next block and crashes somewhere else.")
    for line in textwrap.wrap(body, width - 4):
        out.append(f"   {_highlight(line)}")

    site = _guard_access_site()
    if site:
        ctx = _source_context(site)
        if ctx and site.get("line"):
            out.append("")
            out.append(f"   {C.DIM}the access: {_site(site)}{C.RESET}")
            nw = len(str(ctx[-1][0]))
            for n, text in ctx:
                here = n == site["line"]
                mark = f"{C.RED}\u25b6{C.RESET}" if here else " "
                num = f"{C.RED}{C.BOLD}{n:>{nw}}{C.RESET}" if here else f"{C.DIM}{n:>{nw}}{C.RESET}"
                code = f"{C.BOLD}{text.rstrip()}{C.RESET}" if here else f"{C.DIM}{text.rstrip()}{C.RESET}"
                out.append(f"   {mark} {num} {C.DIM}\u2502{C.RESET} {code[:width + 20]}")
        else:
            out.append("")
            out.append(f"   {C.DIM}the access: {_site(site)}{C.RESET}")
    out.append("")
    out.append(f"   {C.DIM}`why` for the full picture, or `continue` to run on.{C.RESET}")
    return "\n".join(out)


# ------------------------------------------------------------ object graph

def _short(v: "gdb.Value", n: int = 60) -> str:
    try:
        s = str(v)
    except gdb.error as e:
        s = f"<{e}>"
    return s if len(s) <= n else s[: n - 3] + "..."


def object_graph(expr: str, depth: int = 3, max_nodes: int = 40) -> dict:
    root = gdb.parse_and_eval(expr)
    nodes: Dict[str, dict] = {}
    edges: List[dict] = []
    queue: List[Tuple[int, "gdb.Type", int]] = []

    t = root.type.strip_typedefs()
    if t.code == gdb.TYPE_CODE_PTR:
        root_id = f"0x{int(root) & MASK64:x}"
        queue.append((int(root) & MASK64, t.target(), 0))
    elif root.address is not None:
        root_id = f"0x{int(root.address) & MASK64:x}"
        queue.append((int(root.address) & MASK64, root.type, 0))
    else:
        raise gdb.GdbError("whydbg: expression has no address and is not a pointer")

    while queue and len(nodes) < max_nodes:
        addr, typ, d = queue.pop(0)
        nid = f"0x{addr:x}"
        if nid in nodes:
            continue
        node = {"id": nid, "addr": addr, "type": str(typ), "fields": [], **classify(addr)}
        nodes[nid] = node
        if not addr:
            node["status"] = "null"
            continue
        if not readable(addr):
            node["status"] = "invalid"
            continue
        st = typ.strip_typedefs()
        if st.code not in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION):
            continue
        val = gdb.Value(addr).cast(st.pointer()).dereference()
        for field in st.fields():
            if not field.name:
                continue
            fv = val[field.name]
            ft = field.type.strip_typedefs()
            entry = {"name": field.name, "type": str(field.type), "value": _short(fv)}
            if ft.code == gdb.TYPE_CODE_PTR:
                target = int(fv) & MASK64
                entry["ptr"] = target
                tgt = ft.target().strip_typedefs()
                if tgt.code == gdb.TYPE_CODE_FUNC:
                    entry["code_ptr"] = True
                    entry["valid"] = bool(target) and gdb.block_for_pc(target) is not None
                elif target and d + 1 <= depth:
                    edges.append({"from": nid, "to": f"0x{target:x}", "label": field.name})
                    queue.append((target, ft.target(), d + 1))
            node["fields"].append(entry)
    return {"root": root_id, "expr": expr, "nodes": list(nodes.values()), "edges": edges}


# ----------------------------------------------------------- heap summary

def heap_summary(top: int = 10) -> dict:
    h = gp.current_heap()
    states: Dict[str, dict] = {}
    bins: Dict[str, int] = {}
    for c in h.chunks:
        s = states.setdefault(c.state, {"count": 0, "bytes": 0})
        s["count"] += 1
        s["bytes"] += c.size
        for b in c.bins:
            bins[b] = bins.get(b, 0) + 1
    sites: Dict[str, dict] = {}
    for a in gp.TRACKER.allocations:
        if not a.live:
            continue
        key = str(a.alloc.frames[0]) if a.alloc.frames else "??"
        s = sites.setdefault(key, {"site": key, "count": 0, "bytes": 0})
        s["count"] += 1
        s["bytes"] += a.size
    return {
        "heap": {"start": h.start, "end": h.end, "chunks": len(h.chunks),
                 "arena_parsed": h.arena_parsed},
        "states": states,
        "bins": bins,
        "top_live_sites": sorted(sites.values(), key=lambda s: -s["bytes"])[:top],
        "tracked": {"events": len(gp.TRACKER.events),
                    "live": sum(1 for a in gp.TRACKER.allocations if a.live),
                    "freed": sum(1 for a in gp.TRACKER.allocations if not a.live)},
        "issues": [i.to_dict() for i in h.issues],
        "anomalies": list(gp.TRACKER.anomalies),
    }


# ------------------------------------------------------------ HTML report

def report_data(rerun: bool = True) -> dict:
    from whydbg import __version__
    cached = gp.LAST_REPORT
    if cached and cached[0] == gp.STOP_ID and signal_info():
        ex = cached[1]  # already explained at this stop: no second re-run
    else:
        ex = explain_crash(rerun) if signal_info() else None
    try:
        h = gp.current_heap()
        heap = {"start": h.start, "end": h.end}
        chunks = [c.to_dict() for c in h.chunks]
    except gdb.GdbError:
        heap, chunks = None, []
    contents = {}
    for c in chunks[:400]:
        if c["state"] == "top":
            continue
        try:
            contents[hex(c["addr"])] = gp._read(c["user"], min(48, c["size"] - 8)).hex()
        except Exception:
            pass
    return {
        "version": __version__,
        "program": gdb.current_progspace().filename,
        "heap": heap,
        "chunks": chunks,
        "contents": contents,
        "events": [e.to_dict() for e in gp.TRACKER.events],
        "explain": ex,
    }


def write_report(path: str, rerun: bool = True) -> str:
    import json
    from whydbg.jsonfmt import hex_addrs
    data = hex_addrs(report_data(rerun))
    path = os.path.abspath(path)
    if path.endswith(".json"):  # for `python -m whydbg.tui report.json`
        with open(path, "w") as fh:
            json.dump(data, fh, default=str)
        return path
    template = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web", "report.html")
    with open(template) as fh:
        html = fh.read()
    blob = json.dumps(data, default=str).replace("</", "<\\/")
    html = html.replace("/*__WHYDBG_DATA__*/null", blob, 1)
    with open(path, "w") as fh:
        fh.write(html)
    return path
