"""Record one call of a function, instruction by instruction.

`why func --trace` and `why struct` use it. The program is re-run twice:
first to count the calls of the function (a breakpoint that never stops),
then to stop at the call that was live at the crash and single-step it.
Calls inside it are stepped over (`nexti`), so a call to malloc costs one
step. Each step keeps the registers the instruction names, the memory it
touched, and where execution went next.

GDB disables ASLR for programs it starts, so the second run sees the same
addresses: the call is found again by its stack pointer.
"""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import gdb  # type: ignore

from whydbg import gdb_plugin as gp
from whydbg.decode import (Access, arch_of, is_call, mem_access, regs_in,  # noqa: F401
                           A64_REG, X86_REG)

MAX_STEPS = 20000
MAX_SECONDS = 60.0


@dataclass
class Step:
    pc: int
    asm: str
    length: int
    before: Dict[str, int]
    after: Dict[str, int]
    next_pc: Optional[int]
    access: Optional[Access] = None
    signal: Optional[str] = None  # the instruction crashed


@dataclass
class Recording:
    start: int
    end: int
    call: int  # which call of the function (1-based)
    calls: int  # how many calls there were before the crash
    steps: List[Step] = field(default_factory=list)
    stopped: str = ""  # "returned", "crashed", "exited", "limit"
    signal: Optional[str] = None

    def hits(self) -> Dict[int, int]:
        out: Dict[int, int] = {}
        for s in self.steps:
            out[s.pc] = out.get(s.pc, 0) + 1
        return out


LAST: Optional[Recording] = None


# -- reading registers -------------------------------------------------------------

def _read(frame: "gdb.Frame", name: str) -> Optional[int]:
    try:
        return int(frame.read_register(name)) & 0xFFFFFFFFFFFFFFFF
    except (gdb.error, ValueError):
        return None


def _a64_full(name: str) -> str:
    return "x" + name[1:] if name.startswith("w") and name != "wsp" else ("sp" if name == "wsp" else name)


def _signal_now() -> Optional[str]:
    try:
        signo = int(gdb.parse_and_eval("$_siginfo.si_signo"))
    except gdb.error:
        return None
    for name, no in gp.CRASH_SIGNALS.items():
        if no == signo:
            return name
    return None


# -- running -----------------------------------------------------------------------

class _CountBP(gdb.Breakpoint):
    """Counts calls of the function; remembers which ones had the target stack pointer."""

    def __init__(self, addr: int, target_sp: Optional[int], stop_at: Optional[int] = None):
        super().__init__(f"*{addr:#x}", internal=True)
        self.target_sp = target_sp
        self.stop_at = stop_at
        self.count = 0
        self.matching: List[int] = []

    def stop(self) -> bool:
        self.count += 1
        if self.target_sp is not None:
            try:
                older = gdb.newest_frame().older()
                sp = gp._sp(older) if older is not None else None
            except gdb.error:
                sp = None
            if sp != self.target_sp:
                return False
        self.matching.append(self.count)
        return self.stop_at is not None and self.count >= self.stop_at


def _step_over(ret: int, sp: int) -> None:
    """Run a call to its return. `nexti` needs to recognise the callee's frame,
    which fails in stripped code without CFI: a breakpoint on the return
    address, accepted only at this stack pointer (recursion), does not."""
    bp = gdb.Breakpoint(f"*{ret:#x}", internal=True)
    bp.silent = True
    try:
        for _ in range(100000):
            gdb.execute("continue", to_string=True)
            if not gdb.selected_inferior().pid or _signal_now():
                return
            f = gdb.selected_frame()
            if f.pc() == ret and gp._sp(f) == sp:
                return
    finally:
        if bp.is_valid():
            bp.delete()


class _NoContext:
    """GEF redraws its context on every stop: off while stepping."""

    def __enter__(self):
        self.gef = False
        try:
            out = gdb.execute("gef config context.enable", to_string=True)
            if "True" in out:
                gdb.execute("gef config context.enable False", to_string=True)
                self.gef = True
        except gdb.error:
            pass
        return self

    def __exit__(self, *exc):
        if self.gef:
            gdb.execute("gef config context.enable True", to_string=True)
        return False


def record(start: int, end: int, target_frame: Optional["gdb.Frame"] = None,
           max_steps: int = MAX_STEPS, progress=None, on_step=None,
           run_args: Optional[str] = None, remember: bool = True) -> Optional[Recording]:
    """Re-run the program and record the call of [start, end) that was live at
    the crash (the one target_frame belongs to; else the last call). run_args,
    when given, replaces the original arguments (for `why diff`)."""
    global LAST
    target_sp = None
    if target_frame is not None and target_frame.older() is not None:
        target_sp = gp._sp(target_frame.older())
    with gp.quiet(), _NoContext():
        bp = _CountBP(start, target_sp)
        try:
            gp.launch(run_args)
        finally:
            calls, matching = bp.count, list(bp.matching)
            bp.delete()
        if not matching and target_sp is not None:
            # the stack moved (environment differences): fall back to the last call
            bp = _CountBP(start, None)
            try:
                gp.launch(run_args)
            finally:
                calls, matching = bp.count, list(bp.matching)
                bp.delete()
        if not matching:
            return None
        call = matching[-1]
        # heap tracking on for the recorded run: pointers are then named by the
        # call that allocated (and freed) their block
        was_tracking = gp.tracking()
        gp.track_on()
        gp.TRACKER.clear()
        bp = _CountBP(start, None, stop_at=call)
        try:
            gp.launch(run_args)
        finally:
            stopped_at = bp.count
            bp.delete()
        if stopped_at < call or not gp.is_live():
            return None
        rec = Recording(start, end, call, calls)
        try:
            _step(rec, max_steps, progress, on_step)
        finally:
            if not was_tracking:
                gp.track_off()
    if remember:
        LAST = rec
    return rec


def _step(rec: Recording, max_steps: int, progress, on_step=None) -> None:
    frame = gdb.selected_frame()
    archname = arch_of(frame.architecture().name())
    arch = frame.architecture()
    ret_reg = "rax" if archname == "x86" else "x0"
    t0 = time.time()
    while True:
        if len(rec.steps) >= max_steps or time.time() - t0 > MAX_SECONDS:
            rec.stopped = "limit"
            return
        frame = gdb.selected_frame()
        pc = frame.pc()
        if not rec.start <= pc < rec.end:
            # recursion into itself shows up as a deeper frame in range; anything
            # else outside the function means it returned
            rec.stopped = "returned"
            return
        try:
            d = arch.disassemble(pc)[0]
        except gdb.error:
            rec.stopped = "limit"
            return
        asm, length = d["asm"], d["length"]
        names = regs_in(asm, archname)
        before = {}
        for n in names:
            v = _read(frame, n)
            if v is not None:
                before[n] = v
        acc = mem_access(asm, before, pc, length, archname)
        call = is_call(asm)
        try:
            if call:
                _step_over(pc + length, gp._sp(frame))
            else:
                gdb.execute("stepi", to_string=True)
        except gdb.error:
            rec.stopped = "exited"
            return
        if not gp.is_live() or not gdb.selected_inferior().pid:
            rec.steps.append(Step(pc, asm, length, before, {}, None, acc))
            rec.stopped = "exited"
            return
        sig = _signal_now()
        frame2 = gdb.selected_frame()
        after = {}
        for n in names + ([ret_reg] if call else []):
            v = _read(frame2, n)
            if v is not None:
                after[n] = v
        if acc is not None:
            try:
                acc.value = int.from_bytes(gp._read(acc.addr, min(acc.size, 8)), "little")
            except Exception:
                acc.value = None
        step = Step(pc, asm, length, before, after, frame2.pc(), acc, sig)
        rec.steps.append(step)
        if on_step is not None:
            try:
                on_step(step, frame2)
            except Exception as e:
                if os.environ.get("WHYDBG_DEBUG"):
                    print(f"whydbg: step hook: {type(e).__name__}: {e}")
        if sig:
            rec.stopped, rec.signal = "crashed", sig
            gp.LAST_SIGNAL = sig
            return
        if progress and len(rec.steps) % 2000 == 0:
            progress(len(rec.steps))
