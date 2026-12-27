"""`why diff`: why this input crashed and that one did not.

Records the crashing function on two runs - the crash as it stands, and the
program re-run with another input - and compares the two executions: where
control flow first split, which lines ran in one run but not the other, and
the field and register values that differed. The thing a static tool can
never show: not what the code could do, but what made these two runs differ.

    (gdb) run < crash.txt
    (gdb) why diff < good.txt

The second run uses the arguments and redirection given after `why diff`
(what you would type after `run`); with none, it reruns with the original
arguments (useful only for a nondeterministic crash).
"""

from __future__ import annotations

import difflib
import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import gdb  # type: ignore

from whydbg import funcview as fv
from whydbg import gdb_plugin as gp
from whydbg import recorder


def _val(step: recorder.Step) -> Optional[int]:
    """One representative value an instruction produced: what it wrote, or the
    register it changed, or a call's return."""
    if step.access is not None and step.access.value is not None:
        return step.access.value
    if recorder.is_call(step.asm):
        return step.after.get("rax", step.after.get("x0"))
    for k, v in step.after.items():
        if k not in ("sp", "rsp", "x29", "rbp") and step.before.get(k) != v:
            return v
    return None


@dataclass
class LineCmp:
    line: int
    text: str
    a: int = 0  # hits in run A (the crash)
    b: int = 0  # hits in run B
    diffs: List[str] = field(default_factory=list)  # value differences


def _lines_of(rec: recorder.Recording) -> Dict[int, int]:
    out: Dict[int, int] = {}
    cache: Dict[int, int] = {}
    for s in rec.steps:
        if s.pc not in cache:
            cache[s.pc] = gdb.find_pc_line(s.pc).line
        ln = cache[s.pc]
        if ln:
            out[ln] = out.get(ln, 0) + 1
    return out


def _first_divergence(a: recorder.Recording, b: recorder.Recording) -> Optional[Tuple[int, int, int]]:
    """(index, pcA, pcB) of the first instruction where the two runs part."""
    sa, sb = [s.pc for s in a.steps], [s.pc for s in b.steps]
    sm = difflib.SequenceMatcher(None, sa, sb, autojunk=False)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag != "equal":
            pa = sa[i1] if i1 < len(sa) else -1
            pb = sb[j1] if j1 < len(sb) else -1
            return i1, pa, pb
    return None


def _value_diffs(a: recorder.Recording, b: recorder.Recording, namer: fv.Namer) -> Dict[int, List[str]]:
    """Per pc, values that the first shared execution produced differently."""
    def first_vals(rec):
        out = {}
        for s in rec.steps:
            if s.pc not in out:
                out[s.pc] = _val(s)
        return out
    va, vb = first_vals(a), first_vals(b)
    out: Dict[int, List[str]] = {}
    for pc in va:
        if pc in vb and va[pc] != vb[pc] and va[pc] is not None and vb[pc] is not None:
            if _interesting(va[pc], namer) or _interesting(vb[pc], namer):
                out.setdefault(pc, []).append(f"{namer(va[pc])}  vs  {namer(vb[pc])}")
    return out


def _interesting(v: int, namer: fv.Namer) -> bool:
    """A value worth showing in a diff: a small integer, a known pointer, or
    printable bytes. Filters callee-saved register garbage at the prologue."""
    if v < 0x100000:
        return True
    if namer.mapping(v) is not None:
        return True
    from whydbg import exploit as xp
    return xp.controlled(v) is not None


def _how(rec: recorder.Recording) -> str:
    return {"crashed": f"crashed ({rec.signal})", "returned": "returned",
            "exited": "exited", "limit": "hit the step limit"}.get(rec.stopped, rec.stopped)


def render(t: fv.Target, a: recorder.Recording, b: recorder.Recording, width: int = 100) -> str:
    C = gp
    namer = fv.Namer()
    out = [f" {C.CYAN}why diff{C.RESET}  {C.BOLD}{t.name}{C.RESET}",
           f" {C.DIM}A (this crash): {len(a.steps)} insns, {_how(a)}   ·   "
           f"B (other input): {len(b.steps)} insns, {_how(b)}{C.RESET}", ""]
    div = _first_divergence(a, b)
    if div is not None:
        _, pa, pb = div
        la = gdb.find_pc_line(pa).line if pa >= 0 else 0
        lb = gdb.find_pc_line(pb).line if pb >= 0 else 0
        where = f"{os.path.basename(t.symtab.filename)}:{la}" if t.symtab and la else fv.label(pa)
        out.append(f" {C.YELLOW}▸ first diverged at {where}{C.RESET}: "
                   f"A {'→ ' + (f'line {la}' if la else fv.label(pa)) if pa >= 0 else 'ended'}, "
                   f"B {'→ ' + (f'line {lb}' if lb else fv.label(pb)) if pb >= 0 else 'ended'}")
        out.append("")
    src = fv._source_lines(t)
    vdiffs = _value_diffs(a, b, namer)
    if src:
        path, rows = src
        ha, hb = _lines_of(a), _lines_of(b)
        line_vdiffs: Dict[int, List[str]] = {}
        for pc, ds in vdiffs.items():
            line_vdiffs.setdefault(gdb.find_pc_line(pc).line, []).extend(ds)
        numw = len(str(rows[-1].line))
        textw = max(26, min(54, max(len(r.text.rstrip()) for r in rows)))
        for r in rows:
            a_n, b_n = ha.get(r.line, 0), hb.get(r.line, 0)
            only = a_n and not b_n or b_n and not a_n
            body = r.text.rstrip().replace("\t", "    ")
            if len(body) > textw:
                body = body[:textw - 1] + "…"
            counts = ""
            if r.code:
                mark = f"{C.RED}A only{C.RESET}" if a_n and not b_n else (
                    f"{C.GREEN}B only{C.RESET}" if b_n and not a_n else f"A×{a_n} B×{b_n}")
                counts = mark
            note = line_vdiffs.get(r.line, [])
            mark = f"{C.YELLOW}≠{C.RESET}" if (note or only) else " "
            dim = r.code and not a_n and not b_n
            line = f" {mark} {C.DIM}{r.line:>{numw}} │{C.RESET} " + (
                f"{C.DIM}{body:<{textw}}{C.RESET}" if dim else f"{body:<{textw}}")
            tail = []
            if counts:
                tail.append(counts)
            tail += note[:2]
            if tail:
                line += f"  {C.DIM}{'  '.join(t for t in tail if '×' in t or 'only' in t)}{C.RESET}"
                vt = [x for x in tail if "vs" in x]
                if vt:
                    line += f"  {C.YELLOW}{'  '.join(vt)}{C.RESET}"
            out.append(line.rstrip())
        return "\n".join(out)
    # instruction mode
    rowsa = {s.pc: s for s in a.steps}
    ha = a.hits()
    hb = b.hits()
    img = fv.image(t.start)
    base = img[1] if img else 0
    insns = fv._insns(t)
    for r in insns:
        a_n, b_n = ha.get(r.pc, 0), hb.get(r.pc, 0)
        if not a_n and not b_n:
            continue
        mark = f"{C.RED}A{C.RESET}" if a_n and not b_n else (
            f"{C.GREEN}B{C.RESET}" if b_n and not a_n else " ")
        asm = r.asm if len(r.asm) <= 36 else r.asm[:35] + "…"
        line = f" {mark} {C.DIM}+{r.pc - base:<7x}{C.RESET} A×{a_n} B×{b_n}  {asm:<36}"
        if r.pc in vdiffs:
            line += f"  {C.YELLOW}{vdiffs[r.pc][0]}{C.RESET}"
        out.append(line.rstrip())
    return "\n".join(out)


def run(arg: str) -> None:
    if not gp.is_live():
        raise gdb.GdbError("why diff: the program is not running")
    if not gp.can_restart():
        raise gdb.GdbError("why diff re-runs the program: not possible here (attached or remote)")
    run_args = arg.strip() or None
    try:
        orig = gdb.execute("show args", to_string=True)
        m = re.search(r'"(.*)"', orig)
        orig_args = m.group(1) if m else None
    except gdb.error:
        orig_args = None
    t = fv.target("")
    # run A: the crash as it stands (reuse a matching recording if there is one)
    if recorder.LAST is not None and recorder.LAST.start == t.start:
        a = recorder.LAST
    else:
        print(f"{gp.DIM} ▸ recording this crash run{gp.RESET}", flush=True)
        a = recorder.record(t.start, t.end, t.frame)
        if a is None:
            raise gdb.GdbError(f"why diff: {t.name} was not reached on the crash run")
    print(f"{gp.DIM} ▸ re-running with the other input and recording {t.name}{gp.RESET}", flush=True)
    b = recorder.record(t.start, t.end, None, run_args=run_args, remember=False)
    if b is None:
        raise gdb.GdbError(f"why diff: {t.name} was not reached with the other input "
                           f"(it took a different path before the function, or the arguments were wrong)")
    text = render(t, a, b)
    # leave the user back at the crash (run B changed the remembered arguments)
    with gp.quiet():
        try:
            gp.launch(orig_args)
        except gdb.error:
            pass
    print(text)
