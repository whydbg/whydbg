"""AddressSanitizer builds: turn ASan's report into a whydbg verdict.

ASan finds the bug itself and knows where the memory was allocated and
freed. whydbg stops in ASan's `__asan_on_error` hook (called once the report
is printed, before the program dies), reads the report through ASan's public
API and names the bug the same way as for plain builds.
"""

from __future__ import annotations

import re
from typing import List, Optional

import gdb  # type: ignore

from whydbg import gdb_plugin as gp
from whydbg.tracker import Frame

MASK64 = (1 << 64) - 1

# ASan's bug description -> whydbg verdict kind
KINDS = [
    ("heap-use-after-free", "use-after-free"),
    ("stack-use-after-return", "use-after-free"),
    ("stack-use-after-scope", "use-after-free"),
    ("heap-buffer-overflow", "heap-overflow"),
    ("stack-buffer-overflow", "stack-buffer-overflow"),
    ("stack-buffer-underflow", "stack-buffer-overflow"),
    ("dynamic-stack-buffer-overflow", "stack-buffer-overflow"),
    ("global-buffer-overflow", "out-of-bounds"),
    ("container-overflow", "heap-overflow"),
    ("double-free", "double-free"),
    ("bad-free", "invalid-free"),
    ("alloc-dealloc-mismatch", "invalid-free"),
    ("new-delete-type-mismatch", "invalid-free"),
    ("stack-overflow", "stack-exhaustion"),
    ("SEGV", "null-deref"),
    ("memcpy-param-overlap", "memory-corruption"),
    ("negative-size-param", "out-of-bounds"),
    ("calloc-overflow", "out-of-bounds"),
    ("allocation-size-too-big", "out-of-bounds"),
]

_HOOK: Optional[gdb.Breakpoint] = None


class _AsanHook(gdb.Breakpoint):
    def __init__(self):
        super().__init__("__asan_on_error", internal=True)
        self.silent = True

    def stop(self):
        gp.ASAN_STOP = gp.STOP_ID + 1  # the stop event that follows bumps STOP_ID
        return True


def is_asan() -> bool:
    # Must stay side-effect-free: this runs from the new_objfile event, which
    # fires repeatedly as the program starts. Running a CLI command here (e.g.
    # `info address`) can disturb the inferior's startup on some GDB builds, so
    # use symbol lookups and parse_and_eval (plain evaluation) only.
    try:
        if gdb.lookup_global_symbol("__asan_init") is not None:
            return True
    except gdb.error:
        pass
    try:
        # finds the minimal-symbol __asan_init that lookup_global_symbol misses
        gdb.parse_and_eval("__asan_init")
        return True
    except gdb.error:
        return False


def arm(_event=None) -> None:
    """Break in ASan's error hook once the runtime is loaded."""
    global _HOOK
    if _HOOK is not None and _HOOK.is_valid():
        return
    if not is_asan():
        return
    try:
        # created through a nested command so "Function not defined" (libasan
        # not loaded yet: the breakpoint stays pending) is not printed
        gdb.execute("python import whydbg.asan as _a; _a._HOOK = _a._AsanHook()", to_string=True)
    except gdb.error:
        _HOOK = None


def stopped_in_report() -> bool:
    try:
        f = gdb.newest_frame()
        for _ in range(4):
            if f is None:
                break
            if (f.name() or "") == "__asan_on_error":
                return True
            f = f.older()
    except gdb.error:
        pass
    return False


def _call(expr: str) -> Optional[gdb.Value]:
    try:
        return gdb.parse_and_eval(expr)
    except gdb.error:
        return None


def _stack(kind: str, addr: int) -> List[int]:
    """Program counters of ASan's alloc or free stack for addr."""
    buf = _call("(unsigned long *)malloc(8 * 34)")
    if buf is None or not int(buf):
        return []
    b = int(buf) & MASK64
    # libasan with debug info wants its own types (uptr, u32 *); without it, any
    n = _call(f"(unsigned long)__asan_get_{kind}_stack((unsigned long){addr:#x}, (unsigned long *){b:#x}, "
              f"(unsigned long)32, (unsigned int *){b + 8 * 33:#x})") or \
        _call(f"(unsigned long)__asan_get_{kind}_stack((void *){addr:#x}, (void **){b:#x}, 32, "
              f"(int *){b + 8 * 33:#x})")
    out = []
    if n is not None:
        raw = gp._read(b, 8 * min(int(n), 32))
        out = [int.from_bytes(raw[i:i + 8], "little") for i in range(0, len(raw), 8)]
    _call(f"(void)free((void *){b:#x})")
    return out


def _site(pc: int) -> Optional[dict]:
    """The first program frame among ASan's stack PCs (return addresses)."""
    sal = gdb.find_pc_line(pc - 1)
    try:
        block = gdb.block_for_pc(pc - 1)
        fn = block.function.name if block and block.function else None
    except RuntimeError:
        fn = None
    so = gp.objfile_name(pc)
    if so and re.search(r"lib(asan|stdc\+\+|c\.|c-)", so):
        return None
    if fn is None:
        try:
            fn = gdb.execute(f"info symbol {pc:#x}", to_string=True).split()[0]
        except (gdb.error, IndexError):
            fn = None
    return Frame(pc, fn, sal.symtab.filename if sal.symtab else None,
                 sal.line if sal.symtab else None).to_dict()


def _first_site(pcs: List[int]) -> Optional[dict]:
    for pc in pcs:
        s = _site(pc)
        if s and (s.get("file") or s.get("func")):
            if (s.get("func") or "").startswith(("malloc", "calloc", "realloc", "free", "operator ", "__interceptor")):
                continue
            if (s.get("file") or "").startswith(("/usr/include", "/usr/lib")):
                continue  # std::allocator and friends: the caller is the program's line
            return s
    return None


def report(user: Optional["gdb.Frame"], site_of, stack_array=None) -> Optional[dict]:
    """The verdict from ASan's report, or None when not stopped in one."""
    if not stopped_in_report():
        return None
    desc_v = _call("(char *)__asan_get_report_description()")
    desc = desc_v.string() if desc_v is not None and int(desc_v) else ""
    addr = int(_call("(unsigned long)__asan_get_report_address()") or 0) & MASK64
    write = bool(int(_call("(int)__asan_get_report_access_type()") or 0))
    size = int(_call("(unsigned long)__asan_get_report_access_size()") or 0)
    pc = int(_call("(unsigned long)__asan_get_report_pc()") or 0) & MASK64
    kind = next((k for d, k in KINDS if desc.startswith(d)), "unknown")
    where = site_of(user) if user else (_site(pc + 1) if pc else None)
    at = _fmt(where)
    # only heap reports have alloc/free stacks (asking for a stack address hangs)
    heapish = desc.startswith(("heap-", "double-free", "bad-free", "alloc-dealloc", "new-delete",
                               "container-overflow"))
    alloc = _first_site(_stack("alloc", addr)) if addr and heapish else None
    freed = _first_site(_stack("free", addr)) if addr and heapish else None
    region = ""
    name_buf = _call("(char *)calloc(1, 128)")
    if name_buf is not None and int(name_buf) and addr and (heapish or desc.startswith("global")):
        nb = int(name_buf) & MASK64
        rv = _call(f"(char *)__asan_locate_address((unsigned long){addr:#x}, (char *){nb:#x}, "
                   f"(unsigned long)64, (unsigned long *){nb + 64:#x}, (unsigned long *){nb + 72:#x})") or \
            _call(f"(char *)__asan_locate_address((void *){addr:#x}, (char *){nb:#x}, 64, "
                  f"(void **){nb + 64:#x}, (unsigned long *){nb + 72:#x})")
        try:
            rkind = rv.string() if rv is not None and int(rv) else ""
            rname = gp._read(nb, 64).split(b"\0", 1)[0].decode("latin-1")
            rstart = int.from_bytes(gp._read(nb + 64, 8), "little")
            rsize = int.from_bytes(gp._read(nb + 72, 8), "little")
            if rsize and rsize < (1 << 40) and abs(addr - rstart) < (1 << 32):
                rel = addr - rstart
                if rel == rsize:
                    pos = "just past the end of"
                elif rel > rsize:
                    pos = f"{rel - rsize} bytes past the end of"
                elif rel < 0:
                    pos = f"{-rel} bytes before"
                elif rel == 0:
                    pos = "at the start of"
                else:
                    pos = f"{rel} bytes into"
                what = f"`{rname}`" if rname else f"the {rsize}-byte {rkind} region at 0x{rstart:x}"
                region = f"{pos} {what}" + (f" ({rsize} bytes)" if rname else "")
        except Exception:
            region = ""
    if name_buf is not None and int(name_buf):
        _call(f"(void)free((void *){int(name_buf) & MASK64:#x})")
    acc = f"{'write' if write else 'read'} of {size} byte{'s' if size != 1 else ''}"
    parts = [f"ASan: {desc}"]
    if kind == "use-after-free":
        text = f"use-after-free: {at} made a {acc} at 0x{addr:x}"
        if region:
            text += f", {region}"
        if alloc:
            text += f"; the block was allocated at {_fmt(alloc)}"
        if freed:
            text += f" and freed at {_fmt(freed)}"
    elif kind in ("heap-overflow", "stack-buffer-overflow", "out-of-bounds"):
        label = {"heap-overflow": "heap overflow", "stack-buffer-overflow": "stack buffer overflow",
                 "out-of-bounds": "out of bounds"}[kind]
        text = f"{label}: {at} made a {acc} at 0x{addr:x}"
        if region:
            text += f", {region}"
        if alloc and kind == "heap-overflow":
            text += f", allocated at {_fmt(alloc)}"
    elif kind == "double-free" and not freed and region and not region.startswith("at the start"):
        # no first free on record and not the block's start: a pointer malloc never returned
        kind = "invalid-free"
        text = f"invalid free: {at} frees 0x{addr:x}, {region}, not the pointer malloc returned"
        if alloc:
            text += f" (the block was allocated at {_fmt(alloc)})"
    elif kind == "double-free":
        text = f"double free: {at} frees 0x{addr:x} again"
        if freed:
            text += f"; it was first freed at {_fmt(freed)}"
        if alloc:
            text += f" (allocated at {_fmt(alloc)})"
    elif kind == "invalid-free":
        text = f"invalid free: {at} frees 0x{addr:x}, which malloc did not return ({desc})"
    elif kind == "null-deref":
        text = f"null-deref: {at} accessed 0x{addr:x}" if addr < 0x10000 else \
            f"wild pointer: {at} accessed 0x{addr:x} (not mapped)"
        if addr >= 0x10000:
            kind = "memory-corruption"
    else:
        text = f"{desc} at {at}"
    text += f" [{parts[0]}]"
    chain = []
    if alloc:
        chain.append({"order": 1, "kind": "malloc", "addr": addr, "size": 0, "site": alloc})
    if freed:
        chain.append({"order": 2, "kind": "free", "addr": addr, "site": freed})
    if kind == "stack-buffer-overflow" and stack_array:
        hit = stack_array(addr)
        if hit:
            text = text.replace(f" [{parts[0]}]", "") + f", {hit} [{parts[0]}]"
    return {"kind": kind, "text": text, "asan": {"description": desc, "address": addr,
                                                  "write": write, "size": size,
                                                  "alloc_site": alloc, "free_site": freed},
            "chain": chain, "site": where}


def _fmt(site: Optional[dict]) -> str:
    if not site:
        return "??"
    fn = site.get("func") or "??"
    if site.get("file") and site.get("line"):
        import os
        return f"{fn} ({os.path.basename(site['file'])}:{site['line']})"
    return fn
