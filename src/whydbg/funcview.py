"""`why func`: a function as it ran, not as it reads.

IDA and Binary Ninja show what a function could do. This shows what it did
on the way to the crash: every line (or, without source, every instruction)
with how often it ran, the values it produced, which branches went where,
and what each pointer was: which heap block, from which allocation site,
already freed or not.

Instant by default (the values at the crash); `--trace` re-runs the program
and records the last call instruction by instruction (see recorder.py).
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import gdb  # type: ignore

from whydbg import elf as elfmod
from whydbg import gdb_plugin as gp
from whydbg import recorder

C_KEYWORDS = set("""auto break case char const continue default do double else enum extern float
for goto if inline int long register restrict return short signed sizeof static struct switch
typedef union unsigned void volatile while bool true false NULL nullptr new delete this class
public private protected template typename namespace using virtual operator size_t""".split())


# -- images: runtime address <-> file address ---------------------------------------

_ELF_CACHE: Dict[str, Optional[elfmod.Elf]] = {}


def image(pc: int) -> Optional[Tuple[str, int]]:
    """(file path, load base) of the mapped file holding pc."""
    maps = [m for m in gp.mappings() if m[3] and not m[3].startswith("[")]
    for lo, hi, _p, path in maps:
        if lo <= pc < hi:
            return path, min(m[0] for m in maps if m[3] == path)
    return None


def load_elf(path: str) -> Optional[elfmod.Elf]:
    if path not in _ELF_CACHE:
        _ELF_CACHE[path] = elfmod.load(path)
    return _ELF_CACHE[path]


def to_file(pc: int) -> Optional[Tuple[elfmod.Elf, int]]:
    """The ELF holding pc, and pc as an address in that file."""
    img = image(pc)
    if not img:
        return None
    e = load_elf(img[0])
    if e is None:
        return None
    return e, (pc if not e.pie else pc - img[1] + e.link_base)


# -- describing values ------------------------------------------------------------

class Namer:
    """Short descriptions of values: heap blocks, code, strings, the stack."""

    def __init__(self):
        self.maps = gp.mappings()
        try:
            self.heap = gp.current_heap()
        except Exception:
            self.heap = None

    def mapping(self, v: int):
        for m in self.maps:
            if m[0] <= v < m[1]:
                return m
        return None

    def block(self, v: int) -> Optional[str]:
        if self.heap is None:
            return None
        c = self.heap.find(v)
        if c is None or c.is_top:
            return None
        off = v - c.user
        where = f"+{off:#x}" if off else ""
        hist = gp.TRACKER.chunk_history(v)
        a = hist[-1] if hist else None
        if a is not None and a.addr <= v < a.addr + max(a.size, 1):
            site = site_text(a.alloc.frames[0]) if a.alloc.frames else "?"
            state = (f", freed at {site_text(a.free.frames[0]) if a.free.frames else '?'}" if a.free else "")
            return f"heap block{where} ({a.size} B from {site}{state})"
        if (self.heap.chunks and c is self.heap.chunks[0] and self.heap.layout.tcache
                and c.size == self.heap.layout.tcache_chunk_size):
            return f"tcache_perthread_struct{where}"
        state = f", free: {c.bins[0]}" if c.bins else ("" if c.in_use else ", free")
        return f"heap block{where} ({c.user_size} B{state})"

    def __call__(self, v: Optional[int], size: int = 8) -> str:
        if v is None:
            return "?"
        if size < 8 or v < 0x10000:
            return f"{v:#x}" if v > 9 else str(v)
        b = self.block(v)
        if b:
            return f"{v:#x} {b}"
        m = self.mapping(v)
        if m is not None:
            lo, hi, perms, path = m
            if "x" in perms and _is_text(v):
                return f"{v:#x} <{label(v)}>"
            if path == "[stack]":
                return f"{v:#x} (stack)"
            s = cstring(v)
            if s:
                return f"{v:#x} \"{s}\""
            return f"{v:#x} ({data_label(v) or os.path.basename(path) if path else 'anon'})"
        return f"{v:#x} (unmapped)"


def site_text(fr) -> str:
    """A tracker frame as `login (uaf.c:20)`, or `hn+0xc8c` without debug info."""
    if fr.file:
        return f"{fr.func or '??'} ({os.path.basename(fr.file)}:{fr.line})"
    return fr.func or gp.pc_label(fr.pc) or f"{fr.pc:#x}"


def _is_text(v: int) -> bool:
    """In a code section (.text, .plt), not read-only data sharing the segment."""
    hit = to_file(v)
    if not hit:
        return True
    e, fa = hit
    for sec in e.sections.values():
        if sec.addr and sec.addr <= fa < sec.addr + sec.size:
            return sec.name in (".text", ".plt", ".plt.sec", ".plt.got", ".init", ".fini")
    return True


def data_label(v: int) -> Optional[str]:
    """`.bss hn+0x12018` for data in a mapped file: the section and the file address."""
    img = image(v)
    hit = to_file(v)
    if not img or not hit:
        return None
    e, fa = hit
    try:
        out = gdb.execute(f"info symbol {v:#x}", to_string=True).strip()
        if not out.startswith("No symbol"):
            return out.split(" in section ")[0].replace(" + ", "+")
    except gdb.error:
        pass
    for sec in e.sections.values():
        if sec.addr and sec.addr <= fa < sec.addr + sec.size:
            return f"{sec.name} {os.path.basename(img[0])}+{fa:#x}"
    return f"{os.path.basename(img[0])}+{fa:#x}"


def label(pc: int) -> str:
    try:
        out = gdb.execute(f"info symbol {pc:#x}", to_string=True).strip()
        if not out.startswith("No symbol"):
            return re.sub(r" in section .*", "", out).replace(" + ", "+")
    except gdb.error:
        pass
    return gp.pc_label(pc) or f"{pc:#x}"


def cstring(v: int, limit: int = 40) -> Optional[str]:
    try:
        raw = gp._read(v, limit)
    except Exception:
        return None
    s = raw.split(b"\0")[0]
    if len(s) >= 3 and all(0x20 <= c < 0x7F for c in s):
        return s.decode() + ("…" if len(s) == limit else "")
    return None


# -- the function ---------------------------------------------------------------

@dataclass
class Target:
    start: int
    end: int
    name: str
    frame: Optional["gdb.Frame"]
    symtab: Optional[object] = None
    bounds: str = "debug info"
    pc: Optional[int] = None  # where this call is (the crash, or the call site)


def target(location: str) -> Target:
    from whydbg import analysis
    frame = None
    if location:
        try:
            pc = int(gdb.parse_and_eval(location).cast(gdb.lookup_type("long")))
        except gdb.error:
            sym = gdb.lookup_global_symbol(location) or gdb.lookup_symbol(location)[0]
            if sym is None:
                raise gdb.GdbError(f"why func: no function or address `{location}`")
            pc = int(sym.value().address)
    else:
        if not gp.is_live():
            raise gdb.GdbError("why func: the program is not running")
        frame = gdb.selected_frame()
        if not analysis.is_user(frame):
            # stopped in libc (malloc, strcpy...): show the program's caller
            f = gdb.newest_frame()
            while f is not None and not analysis.is_user(f):
                f = f.older()
            frame = f or frame
        pc = frame.pc()
    lookup_pc = pc - 1 if frame is not None and frame.level() > 0 else pc
    block = gdb.block_for_pc(lookup_pc)
    while block is not None and block.function is None:
        block = block.superblock
    if block is not None and block.function is not None:
        fn = block.function
        return Target(block.start, block.end, fn.print_name, frame, fn.symtab, "debug info", pc)
    hit = to_file(lookup_pc)
    if hit:
        e, faddr = hit
        f = e.function_at(faddr)
        if f is not None:
            shift = lookup_pc - faddr
            name = f.name or f"sub_{f.start:x}"
            return Target(f.start + shift, f.end + shift, name, frame, None,
                          "symbols" if f.name else f"{f.how} (stripped)", pc)
    raise gdb.GdbError(f"why func: cannot find the bounds of the function at {pc:#x}")


# -- source view ---------------------------------------------------------------------

def _idents(line: str) -> List[str]:
    line = re.sub(r'"(\\.|[^"\\])*"|\'(\\.|[^\'\\])*\'', '""', line)
    line = re.sub(r"//.*|/\*.*?\*/", "", line)
    out = []
    for w in re.findall(r"\b[A-Za-z_]\w*\b", line):
        if w not in C_KEYWORDS and w not in out:
            out.append(w)
    return out


def _assigned(line: str) -> List[str]:
    """Variables a source line sets: `x = ...`, `x++`, `for (i = 0; ...)`."""
    clean = re.sub(r'"(\\.|[^"\\])*"', '""', line)
    out = re.findall(r"\b([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*(?:[-+*/%&|^]|<<|>>)?=(?!=)", clean)
    out += re.findall(r"\b([A-Za-z_]\w*)\s*(?:\+\+|--)", clean)
    out += re.findall(r"(?:\+\+|--)\s*([A-Za-z_]\w*)", clean)
    return [w for i, w in enumerate(out) if w not in C_KEYWORDS and w not in out[:i]]


def _chains(line: str) -> List[str]:
    """Member and index chains on a line: `u->greet`, `a->db->conn`, `t[i]`."""
    clean = re.sub(r'"(\\.|[^"\\])*"', '""', line)
    found = re.findall(r"\b[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*|\[[A-Za-z_0-9+\- ]+\])+", clean)
    return [re.sub(r"\s+", "", c) for i, c in enumerate(found) if c not in found[:i]]


def _frame_vars(frame: "gdb.Frame") -> Dict[str, "gdb.Symbol"]:
    out: Dict[str, "gdb.Symbol"] = {}
    try:
        block = frame.block()
    except RuntimeError:
        return out
    while block is not None:
        for sym in block:
            if (sym.is_variable or sym.is_argument) and sym.name not in out:
                out[sym.name] = sym
        if block.function is not None:
            break
        block = block.superblock
    return out


def _value_text(val: "gdb.Value", namer: Namer) -> Optional[str]:
    try:
        t = val.type.strip_typedefs()
        if t.code == gdb.TYPE_CODE_PTR:
            return namer(int(val))
        if t.code in (gdb.TYPE_CODE_INT, gdb.TYPE_CODE_ENUM, gdb.TYPE_CODE_BOOL, gdb.TYPE_CODE_CHAR):
            return str(int(val)) if abs(int(val)) < 0x10000 else f"{int(val):#x}"
        if t.code == gdb.TYPE_CODE_FLT:
            return str(float(val))
        if t.code == gdb.TYPE_CODE_ARRAY and t.target().sizeof == 1:
            s = val.string(length=min(t.sizeof, 40), errors="replace").split("\0")[0]
            return f"\"{s}\""
        return None
    except (gdb.error, gdb.MemoryError, ValueError, OverflowError):
        return "<unreadable>"


def _eval(expr: str, frame: "gdb.Frame") -> Optional["gdb.Value"]:
    try:
        old = gdb.selected_frame()
    except gdb.error:
        old = None
    try:
        frame.select()
        with _NoCalls():
            v = gdb.parse_and_eval(expr)
            v.fetch_lazy()
        return v
    except (gdb.error, gdb.MemoryError, RuntimeError):
        return None
    finally:
        if old is not None:
            try:
                old.select()
            except gdb.error:
                pass


class _NoCalls:
    def __enter__(self):
        try:
            self.old = gdb.parameter("may-call-functions")
            gdb.execute("set may-call-functions off", to_string=True)
        except (gdb.error, RuntimeError):
            self.old = None

    def __exit__(self, *exc):
        if self.old is not None:
            gdb.execute(f"set may-call-functions {'on' if self.old else 'off'}", to_string=True)


@dataclass
class LineInfo:
    line: int
    text: str
    hits: int = 0
    values: Dict[str, List[str]] = field(default_factory=dict)  # var -> distinct values in order
    code: bool = False  # has machine code
    crash: bool = False
    note: str = ""


def _source_lines(t: Target) -> Optional[Tuple[str, List[LineInfo]]]:
    symtab = t.symtab
    if symtab is None:
        return None
    path = symtab.fullname()
    try:
        with open(path, errors="replace") as fh:
            text = fh.read().split("\n")
    except OSError:
        return None
    lines = set()
    try:
        for item in symtab.linetable():
            if t.start <= item.pc < t.end and item.line:
                lines.add(item.line)
    except (RuntimeError, AttributeError):
        pass
    if not lines:
        return None
    lo, hi = min(lines), max(lines)
    # the signature line before the first code line, and a closing brace after
    while lo > 1 and lo > min(lines) - 3 and not text[lo - 2].strip().endswith(")") and "{" not in text[lo - 1]:
        lo -= 1
    if hi < len(text) and text[hi].strip() == "}":
        hi += 1
    return path, [LineInfo(n, text[n - 1] if n - 1 < len(text) else "", code=n in lines)
                  for n in range(lo, hi + 1)]


def _record_lines(t: Target, rows: List[LineInfo], rec: recorder.Recording) -> None:
    byline = {r.line: r for r in rows}
    cache: Dict[int, int] = {}

    def line_of(pc: int) -> int:
        if pc not in cache:
            cache[pc] = gdb.find_pc_line(pc).line
        return cache[pc]

    prev = None
    for s in rec.steps:
        ln = line_of(s.pc)
        if ln != prev and ln in byline:
            byline[ln].hits += 1
        prev = ln
    for ln, snaps in LINE_VALUES.items():
        r = byline.get(ln)
        if r is None:
            continue
        for var, vals in snaps.items():
            r.values.setdefault(var, [])
            for v in vals:
                if not r.values[var] or r.values[var][-1] != v:
                    r.values[var].append(v)


LINE_VALUES: Dict[int, Dict[str, List[str]]] = {}


def _line_snapshotter(t: Target, rows: List[LineInfo]):
    """A recorder hook: when execution leaves a line, note the values it set."""
    byline = {r.line: r for r in rows}
    sets = {r.line: _assigned(r.text) for r in rows}
    namer_box: List[Optional[Namer]] = [None]
    LINE_VALUES.clear()
    cache: Dict[int, int] = {}

    def line_of(pc: int) -> int:
        if pc not in cache:
            cache[pc] = gdb.find_pc_line(pc).line
        return cache[pc]

    def hook(step: recorder.Step, frame: "gdb.Frame") -> None:
        if step.next_pc is None:
            return
        ln = line_of(step.pc)
        if ln not in byline or not sets.get(ln) or line_of(step.next_pc) == ln:
            return
        if namer_box[0] is None:
            namer_box[0] = Namer()
        vars_ = _frame_vars(frame)
        for name in sets[ln]:
            sym = vars_.get(name)
            if sym is None:
                continue
            try:
                txt = _value_text(sym.value(frame), namer_box[0])
            except (gdb.error, RuntimeError):
                txt = None
            if txt:
                LINE_VALUES.setdefault(ln, {}).setdefault(name, []).append(txt)
    return hook


def _instant_lines(t: Target, rows: List[LineInfo]) -> None:
    if t.frame is None:
        return
    namer = Namer()
    vars_ = _frame_vars(t.frame)
    at = gdb.find_pc_line(t.pc - 1 if t.frame.level() > 0 else t.pc).line
    for r in rows:
        if r.line == at:
            r.crash = True
            names = [c for c in _chains(r.text)] + [w for w in _idents(r.text) if w in vars_]
        else:
            names = [w for w in _assigned(r.text) if w in vars_]
        for name in names:
            v = _eval(name, t.frame) if name not in vars_ else _safe_value(vars_[name], t.frame)
            if v is None:
                continue
            txt = _value_text(v, namer)
            if txt:
                r.values[name] = [txt]


def _safe_value(sym, frame):
    try:
        return sym.value(frame)
    except (gdb.error, RuntimeError):
        return None


# -- instruction view ---------------------------------------------------------------

@dataclass
class InsnInfo:
    pc: int
    asm: str
    hits: int = 0
    note: str = ""
    crash: bool = False
    taken: Tuple[int, int] = (0, 0)  # (taken, executed) for conditional branches


COND_BRANCH = re.compile(r"\s*(j(?!mp)\w+|b\.\w+|cbn?z|tbn?z)\b")


def _insns(t: Target) -> List[InsnInfo]:
    arch = gdb.selected_frame().architecture() if gp.is_live() else gdb.selected_inferior().architecture()
    out = []
    pc = t.start
    while pc < t.end and len(out) < 4000:
        try:
            d = arch.disassemble(pc)[0]
        except gdb.error:
            break
        out.append(InsnInfo(pc, re.sub(r"\s+", " ", d["asm"]).strip()))
        pc += d["length"]
    return out


def _record_insns(rows: List[InsnInfo], rec: recorder.Recording) -> None:
    namer = Namer()
    byp = {r.pc: r for r in rows}
    last: Dict[int, recorder.Step] = {}
    for s in rec.steps:
        r = byp.get(s.pc)
        if r is None:
            continue
        r.hits += 1
        last[s.pc] = s
        if COND_BRANCH.match(r.asm) and s.next_pc is not None:
            tk, ex = r.taken
            r.taken = (tk + (s.next_pc != s.pc + s.length), ex + 1)
    for pc, s in last.items():
        r = byp[pc]
        parts = []
        if s.access is not None:
            a = s.access
            arrow = "←" if a.store else "→"
            parts.append(f"[{namer(a.addr)}] {arrow} {namer(a.value, a.size)}")
        if recorder.is_call(s.asm):
            ret = s.after.get("rax", s.after.get("x0"))
            if ret is not None and not s.signal:
                parts.append(f"returned {namer(ret)}")
        else:
            changed = [(k, v) for k, v in s.after.items() if s.before.get(k) != v
                       and k not in ("sp", "rsp", "x29", "rbp")]
            if changed and s.access is None:
                k, v = changed[0]
                parts.append(f"{k} = {namer(v)}")
        if r.taken[1]:
            parts.append(f"taken {r.taken[0]}/{r.taken[1]}")
        if s.signal:
            r.crash = True
            parts.append(f"✖ {s.signal}")
        r.note = "  ".join(parts)


def _instant_insns(t: Target, rows: List[InsnInfo]) -> List[InsnInfo]:
    """Without a recording: a window around this call's pc, the registers it uses."""
    if t.pc is None or t.frame is None:
        return rows
    pc = t.pc
    # an outer frame's pc is the return address: the call is the instruction before it
    before = (lambda r: r.pc < pc) if t.frame.level() > 0 else (lambda r: r.pc <= pc)
    idx = max((i for i, r in enumerate(rows) if before(r)), default=0)
    namer = Namer()
    archname = recorder.arch_of(t.frame.architecture().name())
    r = rows[idx]
    vals = []
    for n in recorder.regs_in(r.asm, archname):
        v = recorder._read(t.frame, n)
        if v is not None:
            vals.append(f"{n} = {namer(v)}")
    r.note = "  ".join(vals[:3])
    if gp.crashed():
        r.crash = True
        if t.frame.level() == 0:
            r.note += f"  ✖ {gp.LAST_SIGNAL}"
        else:
            inner = gdb.newest_frame()
            r.note += f"  ✖ {gp.LAST_SIGNAL} inside {inner.name() or label(inner.pc())}"
    lo, hi = max(0, idx - 14), min(len(rows), idx + 6)
    return rows[lo:hi]


# -- output ---------------------------------------------------------------------------

def render(t: Target, rec: Optional[recorder.Recording], width: int = 100) -> str:
    C = gp
    src = _source_lines(t)
    head = f"{C.BOLD}{t.name}{C.RESET}"
    if src:
        head += f" ({os.path.basename(src[0])})"
    else:
        img = image(t.start)
        if img:
            head += f"  {os.path.basename(img[0])}+{t.start - img[1]:#x}‥{t.end - img[1]:#x}"
        head += f"  {C.DIM}bounds from {t.bounds}{C.RESET}"
    if rec is not None:
        how = {"crashed": f"crashed ({rec.signal})", "returned": "returned", "exited": "the program exited",
               "limit": f"stopped after {len(rec.steps)} steps (limit)"}.get(rec.stopped, rec.stopped)
        sub = f"call {rec.call} of {rec.calls} · {len(rec.steps)} instructions · {how}"
    elif t.frame is not None:
        sub = "values at the crash (instant) · `why func --trace` records the whole call"
    else:
        sub = "static (not on the stack)"
    out = [f" {C.CYAN}why func{C.RESET}  {head}", f" {C.DIM}{sub}{C.RESET}", ""]
    if src:
        path, rows = src
        if rec is not None:
            _record_lines(t, rows, rec)
            crash_line = None
            if rec.stopped == "crashed" and rec.steps:
                crash_line = gdb.find_pc_line(rec.steps[-1].pc).line
            for r in rows:
                r.crash = r.line == crash_line
        else:
            _instant_lines(t, rows)
        numw = len(str(rows[-1].line))
        textw = max(28, min(56, max(len(r.text.rstrip()) for r in rows)))
        for r in rows:
            mark = f"{C.RED}▶{C.RESET}" if r.crash else " "
            body = r.text.rstrip().replace("\t", "    ")
            if len(body) > textw:
                body = body[:textw - 1] + "…"
            note = []
            if rec is not None and r.code:
                note.append(f"×{r.hits}" if r.hits else f"{C.DIM}not run{C.RESET}")
            for var, vals in r.values.items():
                if len(vals) <= 3:
                    note.append(f"{var} = {', '.join(vals)}")
                else:
                    note.append(f"{var}: {vals[0]} → {vals[-1]} ({len(vals)} values)")
            if r.crash and (rec is None or rec.signal):
                note.append(f"{C.RED}✖ {rec.signal if rec else gp.LAST_SIGNAL}{C.RESET}")
            dim = rec is not None and r.code and not r.hits
            line = f" {mark} {C.DIM}{r.line:>{numw}} │{C.RESET} " + (f"{C.DIM}{body:<{textw}}{C.RESET}" if dim else f"{body:<{textw}}")
            if note:
                line += f"  {C.YELLOW}{'  '.join(note)}{C.RESET}"
            out.append(line.rstrip())
        return "\n".join(out)
    rows = _insns(t)
    if rec is not None:
        _record_insns(rows, rec)
        shown = _collapse(rows)
    else:
        shown = _instant_insns(t, rows)
    img = image(t.start)
    base = img[1] if img else 0
    for r in shown:
        if r is None:
            continue
        if isinstance(r, str):
            out.append(f"   {C.DIM}{r}{C.RESET}")
            continue
        mark = f"{C.RED}▶{C.RESET}" if r.crash else " "
        hits = (f"×{r.hits:<4}" if r.hits else f"{C.DIM}  ·  {C.RESET}") if rec is not None else ""
        asm = r.asm if len(r.asm) <= 40 else r.asm[:39] + "…"
        dim = rec is not None and not r.hits
        line = f" {mark} {C.DIM}+{r.pc - base:<7x}{C.RESET} {hits} " + (f"{C.DIM}{asm:<40}{C.RESET}" if dim else f"{asm:<40}")
        if r.note:
            line += f"  {C.YELLOW}{r.note}{C.RESET}"
        out.append(line.rstrip())
    return "\n".join(out)


def _collapse(rows: List[InsnInfo]) -> list:
    """Keep what ran; fold runs of four or more instructions that never ran."""
    out: list = []
    run: List[InsnInfo] = []
    for r in rows + [None]:
        if r is not None and not r.hits:
            run.append(r)
            continue
        if len(run) >= 4:
            out.append(f"┆ {len(run)} instructions not run")
        else:
            out.extend(run)
        run = []
        if r is not None:
            out.append(r)
    return out


def to_json(t: Target, rec: Optional[recorder.Recording]) -> dict:
    img = image(t.start)
    base = img[1] if img else 0
    d = {"name": t.name, "start": t.start, "end": t.end, "bounds": t.bounds,
         "image": img[0] if img else None, "offset": t.start - base}
    if rec is not None:
        hits = rec.hits()
        d.update({"call": rec.call, "calls": rec.calls, "stopped": rec.stopped, "signal": rec.signal,
                  "steps": len(rec.steps),
                  "executed": [{"offset": pc - base, "hits": n} for pc, n in sorted(hits.items())]})
    return d


def run(arg: str) -> None:
    flags = {w for w in arg.split() if w.startswith("--")}
    location = " ".join(w for w in arg.split() if not w.startswith("--"))
    t = target(location)
    rec = None
    if "--trace" in flags:
        if not gp.can_restart():
            raise gdb.GdbError("why func --trace re-runs the program: not possible here "
                               "(attached or remote)")
        print(f"{gp.DIM} ▸ re-running to record {t.name} instruction by instruction{gp.RESET}", flush=True)
        src = _source_lines(t)
        hook = _line_snapshotter(t, src[1]) if src else None
        rec = recorder.record(t.start, t.end, t.frame, on_step=hook,
                              progress=lambda n: print(f"{gp.DIM}   {n} instructions…{gp.RESET}", flush=True))
        if rec is None:
            raise gdb.GdbError(f"why func: {t.name} was not called on the re-run")
        if rec.stopped != "crashed" and gp.is_live():
            with gp.quiet():
                try:
                    gdb.execute("continue", to_string=True)  # back to the crash, like before
                except gdb.error:
                    pass
    elif recorder.LAST is not None and recorder.LAST.start == t.start and gp.is_live():
        rec = recorder.LAST  # recorded earlier in this session
    if "--json" in flags:
        print(json.dumps(to_json(t, rec), default=str))
        return
    print(render(t, rec))
    if "--c" in flags:
        from whydbg import agent
        listing = gp_strip(render(t, rec))
        agent.ask("Rewrite this function as readable C. Name variables and fields from what the "
                  "runtime values show (heap blocks, strings, call results), mark the line that "
                  "crashed, and keep it short. Use GDB to check what you are unsure of.\n\n" + listing,
                  new=True)


def gp_strip(s: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", s)
