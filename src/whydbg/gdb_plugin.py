"""GDB commands for whydbg. Loaded by gdbinit.py inside GDB's Python.

Commands (prefix ``why``, chosen so it can run next to pwndbg or GEF):
  why track [on|off|clear]   record malloc/calloc/realloc/free with call sites
  why heap [--json]          list chunks of the main heap with free-bin labels
  why chunk <expr> [--json]  explain one address: chunk state + alloc/free history
  why events [N]             show the last N recorded heap events
  why explain [--json]       explain why the program crashed (re-runs it)
  why who-wrote <expr>       re-run and list every write to an address
  why summary [--json]       compact heap summary
  why graph <expr>           objects reachable from a variable
  why report [path]          HTML (or .json) report with a timeline scrubber
  why tui                    full-screen terminal view: chain, heap map, timeline
"""

from __future__ import annotations

import json
import os
import re
import struct
import sys
from typing import Dict, List, Optional

import gdb  # type: ignore

from whydbg import heap as heapmod
from whydbg.tracker import Frame, Tracker

TRACKER = Tracker()
# Last stop: signal name (SIGSEGV, ...) or None. Remote targets may not
# provide $_siginfo, so the stop event is the fallback.
LAST_SIGNAL: Optional[str] = None
CRASH_SIGNALS = {"SIGSEGV": 11, "SIGBUS": 7, "SIGABRT": 6, "SIGILL": 4, "SIGFPE": 8}
HINTS = "full"  # auto verdict on crash: "full" report, one "line", or "off"
PROMPT = "auto"  # the `why➤` prompt: "auto" (only in plain GDB), "on", or "off"
_PREV_PROMPT_HOOK = None
_QUIET = 0
# When set, the return breakpoint of this allocation seq stops the program
# (used by the re-execution engine to stop right after an allocation).
STOP_AT_SEQ: Optional[int] = None
# Addresses whose 8-byte values are recorded at every heap event (PROBE_LOG:
# [(seq, {addr: value})]). Used to find which event interval changed them
# when hardware watchpoints fail.
PROBES: List[int] = []
PROBE_LOG: List[tuple] = []


def _probe(seq: int) -> None:
    if not PROBES:
        return
    vals = {}
    for a in PROBES:
        try:
            vals[a] = int.from_bytes(_read(a, 8), "little")
        except Exception:
            vals[a] = None
    PROBE_LOG.append((seq, vals))
MAX_FRAMES = 8
ALLOC_FUNCS = {"malloc", "calloc", "realloc", "free", "__libc_malloc", "__libc_calloc",
               "__libc_realloc", "__libc_free", "reallocarray", "__libc_reallocarray"}
# Wrappers whose inner allocator call is the user's allocation (not nested).
_WRAPPERS = {"reallocarray", "__libc_reallocarray"}


def _fname(frame) -> str:
    """Function name without glibc's internal-alias prefix (__GI___libc_realloc)."""
    name = (frame.name() if frame is not None else None) or ""
    return name[5:] if name.startswith("__GI_") else name


# ---------------------------------------------------------------- arch helpers

def _arch() -> str:
    return gdb.selected_frame().architecture().name()


def _arg(n: int) -> int:
    regs = {
        "x86-64": ["$rdi", "$rsi", "$rdx"],
        "aarch64": ["$x0", "$x1", "$x2"],
    }
    arch = _arch()
    key = "x86-64" if "x86-64" in arch else "aarch64" if "aarch64" in arch else None
    if key is None:
        raise gdb.GdbError(f"whydbg: unsupported architecture {arch}")
    return int(gdb.parse_and_eval(regs[key][n])) & 0xFFFFFFFFFFFFFFFF


def _retval() -> int:
    reg = "$rax" if "x86-64" in _arch() else "$x0"
    return int(gdb.parse_and_eval(reg)) & 0xFFFFFFFFFFFFFFFF


def _read(addr: int, size: int) -> bytes:
    return gdb.selected_inferior().read_memory(addr, size).tobytes()


SYSTEM_LIBS = ("libc.", "libc-", "ld-", "ld.so", "libstdc++", "libgcc", "libpthread", "libasan", "libubsan",
               "libhwasan")


def is_system_frame(f: "gdb.Frame") -> bool:
    """libc/libstdc++ code, or template code from system headers inlined into the program."""
    so = objfile_name(f.pc())
    if so and os.path.basename(so).startswith(SYSTEM_LIBS):
        return True
    sal = f.find_sal()
    return bool(sal.symtab and sal.symtab.filename.startswith(("/usr/include", "/usr/lib")))


_WRAPPER_RE = re.compile(r"(?:^|_)(?:x|g_|[a-z]{0,6}_)?(?:m|c|re)?alloc_?$|^[a-z]+M_\w*(?:malloc|realloc)_?$|"
                         r"^(?:x|safe_?|checked_?)(?:malloc|calloc|realloc|strdup)$|"
                         # js_defaultalloc, js_malloc, js_free, g_free: the
                         # program's allocator layers, whatever their prefix
                         r"^[a-z]{1,3}_(?:[a-z]{0,10})?(?:alloc|free)_?$", re.I)


def _is_wrapper(frame) -> bool:
    return bool(_WRAPPER_RE.search(_fname(frame)))


def _caller_frames(start: "gdb.Frame") -> List[Frame]:
    """Frames above the allocator entry. Leading allocator, libstdc++ and
    system-header frames (operator new, std::allocator) are skipped so the
    first frame is the program's own call site."""
    raw = []
    f = start.older()
    while f is not None and len(raw) < MAX_FRAMES + 8:
        raw.append(f)
        f = f.older()
    k = 0
    while k < len(raw) - 1 and (_fname(raw[k]) in ALLOC_FUNCS or is_system_frame(raw[k])):
        k += 1
    # The program's own allocator wrappers (xmalloc, l_alloc, luaM_malloc_,
    # g_realloc): the call site that matters is the caller's.
    while k < len(raw) - 1 and _is_wrapper(raw[k]):
        k += 1
    out: List[Frame] = []
    for f in raw[k:k + MAX_FRAMES]:
        sal = f.find_sal()
        name = f.name() or (pc_label(f.pc()) if not sal.symtab else None)
        out.append(Frame(f.pc(), name, sal.symtab.filename if sal.symtab else None,
                         sal.line if sal.symtab else None))
    return out


def objfile_name(pc: int) -> Optional[str]:
    """Shared object (or executable) containing pc, also for add-symbol-file objfiles."""
    name = gdb.solib_name(pc)
    if name:
        return name
    try:
        obj = gdb.current_progspace().objfile_for_address(pc)
    except (AttributeError, gdb.error):
        return None
    if obj is None or obj.filename == gdb.current_progspace().filename:
        return None
    return obj.filename


_MAPS_CACHE: dict = {}


def pc_label(pc: int) -> Optional[str]:
    """`binary+0x9a4` for code without symbols: the offset from the file's load
    address, as Ghidra, IDA and objdump show it for a PIE (for a non-PIE
    binary, the address itself)."""
    pid = gdb.selected_inferior().pid
    for attempt in range(2):
        maps = _MAPS_CACHE.get(pid)
        if maps is None or attempt:
            maps = _MAPS_CACHE[pid] = [m for m in mappings() if m[3] and not m[3].startswith("[")]
        for lo, hi, _perms, path in maps:
            if lo <= pc < hi:
                name = os.path.basename(path)
                if not _is_pie(path):  # fixed addresses: the address is what tools show
                    return f"{name}@0x{pc:x}"
                base = min(m[0] for m in maps if m[3] == path)
                return f"{name}+0x{pc - base:x}"
    return None


_PIE: dict = {}


def _is_pie(path: str) -> bool:
    if path not in _PIE:
        try:
            with open(path, "rb") as fh:
                head = fh.read(18)
            _PIE[path] = head[:4] == b"\x7fELF" and head[16] == 3  # ET_DYN
        except OSError:
            _PIE[path] = True
    return _PIE[path]


def in_main_executable(pc: int) -> bool:
    prog = gdb.current_progspace().filename
    if not prog:
        return False
    try:
        obj = gdb.current_progspace().objfile_for_address(pc)
        if obj is not None:
            return obj.filename == prog
    except (AttributeError, gdb.error):
        pass
    label = pc_label(pc)
    return bool(label) and label.startswith(os.path.basename(prog))


def _from_loader(frame: "gdb.Frame") -> bool:
    """ld.so has its own minimal malloc before libc is relocated; ignore it."""
    name = os.path.basename(objfile_name(frame.pc()) or "")
    return name.startswith("ld-") or name.startswith("ld.so")  # ld.so: a CTF's patched loader


def _nested() -> bool:
    """True when called from inside another allocator (e.g. realloc -> malloc).

    The caller-frame check misses tail calls (glibc's realloc(NULL, n) jumps
    straight into malloc), so also skip while this thread has an allocator
    call in flight."""
    if _inflight_here(gdb.newest_frame()):
        return True
    f = gdb.newest_frame().older()
    if f is None:
        return False
    name = _fname(f)
    # glibc frees thread caches on thread exit (tcache_thread_shutdown): internal
    return (name in ALLOC_FUNCS and name not in _WRAPPERS) or \
        name.startswith(("tcache_", "_int_", "arena_", "malloc_"))


# thread -> tracked allocator calls that have not returned yet:
# [(_ReturnBP, (entry sp, return address))]
_INFLIGHT: dict = {}


def _sp(frame: "gdb.Frame") -> int:
    try:
        return int(frame.read_register("sp")) & ((1 << 64) - 1)
    except (gdb.error, ValueError):
        return 0


def _entry_key(frame: "gdb.Frame") -> tuple:
    older = frame.older()
    try:
        ret = older.pc() if older is not None else 0
    except gdb.error:
        ret = 0
    return _sp(frame), ret


def _inflight_here(frame: "gdb.Frame") -> bool:
    """Is this allocator entry inside a tracked call that has not returned?

    Decided by the stack, not a counter: a return breakpoint that never fires
    (GDB drops it across some dlopen calls, longjmp skips it) must not make
    every later call look nested."""
    calls = _INFLIGHT.get(_thread_key())
    if not calls:
        return False
    sp, ret = _entry_key(frame)
    # Deeper on the stack: called from inside it. Same sp and return address:
    # a tail call (glibc's realloc(NULL, n) branches to malloc after popping
    # its frame).
    live = [(bp, (esp, eret)) for bp, (esp, eret) in calls if bp.is_valid() and
            (not sp or sp < esp or (sp == esp and ret == eret))]
    if live:
        _INFLIGHT[_thread_key()] = live
    else:
        _INFLIGHT.pop(_thread_key(), None)
    for bp, _ in calls:
        if (bp, _) not in live and bp.is_valid():
            try:
                bp.delete()
            except gdb.error:
                pass
    return bool(live)


def _thread_key() -> int:
    t = gdb.selected_thread()
    return t.global_num if t is not None else 0


def thread_info() -> Optional[dict]:
    """The crashing thread and how many threads the program has, or None when
    this is a single-threaded program (or the info is unavailable)."""
    try:
        threads = gdb.selected_inferior().threads()
        cur = gdb.selected_thread()
    except gdb.error:
        return None
    if not threads or cur is None or len(threads) < 2:
        return None
    return {"num": cur.num, "global_num": cur.global_num,
            "name": cur.name or "", "total": len(threads)}


def _reset_inflight(_event=None) -> None:
    _INFLIGHT.clear()
    for bp in _RETURN_SITES.values():
        if bp.is_valid():
            bp.calls = []


# ----------------------------------------------------------------- tracking

class _Pending:
    """An allocator call that has not returned yet."""

    def __init__(self, frame, kind: str, size: int, frames: List[Frame], old: int = 0):
        self.kind, self.size, self.frames, self.old = kind, size, frames, old
        self.thread = _thread_key()
        # The caller's stack pointer, which the return restores exactly. The
        # breakpoint's own sp is not it: without symbols GDB may place the
        # breakpoint after the prologue has pushed a frame.
        older = frame.older()
        self.entry_sp = _sp(older) if older is not None else 0
        self.valid = True

    def is_valid(self) -> bool:
        return self.valid

    def delete(self) -> None:
        self.valid = False


class _ReturnSiteBP(gdb.Breakpoint):
    """One permanent breakpoint per return address of an allocator call.

    A FinishBreakpoint per call costs GDB ~8 ms to create and remove; a
    breakpoint that stays in place costs ~0.1 ms a hit. Call sites are few,
    calls are many."""

    def __init__(self, addr: int):
        super().__init__(f"*{addr:#x}", internal=True)
        self.silent = True
        self.calls: List[_Pending] = []

    def stop(self):
        thread = _thread_key()
        sp = _sp(gdb.newest_frame())
        mine = [p for p in self.calls if p.thread == thread and p.valid and p.entry_sp == sp]
        if not mine:
            return False  # a deeper (recursive) call returning here, or a stale entry
        call = mine[-1]
        # calls below this frame that never returned (longjmp) are gone too
        self.calls = [p for p in self.calls if p.valid and p is not call
                        and not (p.thread == thread and p.entry_sp < sp)]
        call.valid = False
        calls = [c for c in _INFLIGHT.get(thread, []) if c[0].valid]
        if calls:
            _INFLIGHT[thread] = calls
        else:
            _INFLIGHT.pop(thread, None)
        ret = _retval()
        if call.kind == "realloc":
            if call.old and ret:
                fev = TRACKER.on_free(call.old, call.frames, kind="realloc", thread=call.thread)
                _guard_on_free(fev)
            elif call.old and not call.size:  # realloc(p, 0) frees p
                fev = TRACKER.on_free(call.old, call.frames, thread=call.thread)
                _guard_on_free(fev)
                return False
        ev = TRACKER.on_alloc(call.kind, ret, call.size, call.frames, thread=call.thread)
        _guard_on_alloc(ret, call.size)
        _probe(ev.seq)
        return STOP_AT_SEQ is not None and ev.seq == STOP_AT_SEQ


_RETURN_SITES: dict = {}


def _await_return(frame, kind: str, size: int, frames: List[Frame], old: int = 0) -> None:
    older = frame.older()
    if older is None:
        return
    addr = older.pc()
    bp = _RETURN_SITES.get(addr)
    if bp is None or not bp.is_valid():
        bp = _RETURN_SITES[addr] = _ReturnSiteBP(addr)
    call = _Pending(frame, kind, size, frames, old)
    bp.calls.append(call)
    _INFLIGHT.setdefault(call.thread, []).append((call, _entry_key(frame)))


def _drop_return_sites(_event=None) -> None:
    """Return addresses change when the program is loaded elsewhere."""
    _MAPS_CACHE.clear()
    for bp in _RETURN_SITES.values():
        if bp.is_valid():
            bp.delete()
    _RETURN_SITES.clear()


class _EntryBP(gdb.Breakpoint):
    def __init__(self, spec: str, kind: str):
        super().__init__(spec, internal=True)
        self.silent = True
        self.kind = kind

    def stop(self):
        frame = gdb.newest_frame()
        if _from_loader(frame) or _nested():
            return False
        frames = _caller_frames(frame)
        if self.kind == "free":
            ev = TRACKER.on_free(_arg(0), frames, thread=_thread_key())
            _guard_on_free(ev)
            _probe(ev.seq)
            return STOP_AT_SEQ is not None and ev.seq == STOP_AT_SEQ
        if self.kind == "malloc":
            size, old = _arg(0), 0
        elif self.kind == "calloc":
            size, old = _arg(0) * _arg(1), 0
        else:  # realloc
            old, size = _arg(0), _arg(1)
        _await_return(frame, self.kind, size, frames, old)
        return False


_BREAKPOINTS: List[gdb.Breakpoint] = []


def _create_breakpoints() -> None:
    for spec, kind in (("malloc", "malloc"), ("calloc", "calloc"),
                       ("realloc", "realloc"), ("free", "free")):
        _BREAKPOINTS.append(_EntryBP(spec, kind))


def track_on() -> None:
    if _BREAKPOINTS:
        return
    gdb.events.exited.connect(_reset_inflight)
    gdb.events.exited.connect(_drop_return_sites)
    # Before `run`, libc is not loaded and GDB prints 'Function "calloc" not
    # defined.' for each pending breakpoint. Create them through a nested
    # `python` command so that noise is captured instead of printed.
    gdb.execute("python import whydbg.gdb_plugin as _w; _w._create_breakpoints()",
                to_string=True)


def tracking() -> bool:
    return bool(_BREAKPOINTS)


def track_off() -> None:
    while _BREAKPOINTS:
        _BREAKPOINTS.pop().delete()
    _drop_return_sites()


# ----------------------------------------------- live guard (ASan without rebuild)

# `why guard` catches a use-after-free or heap overflow the instant the program
# touches the wrong memory -- long before the eventual crash, or when there
# would never be one. It reuses the malloc/free hooks (track_on) and puts a
# hardware watchpoint on each freed block and on the bytes just past each live
# block. Watchpoints are scarce, so it guards a rolling window of the most
# recent blocks. It needs no ASan and no recompile: it works on the binary you
# already have.

GUARD = "off"              # "off" | "on"
_GUARD_MAX = 4             # total hardware watchpoints we may hold at once
_GUARD_BLOCKS: List[dict] = []   # each: {"base", "kind", "info", "wps":[_GuardWP]}
GUARD_HIT: Optional[dict] = None   # the access the guard caught, for the report


class _GuardWP(gdb.Breakpoint):
    """Watch one 8-byte slot and stop only when the *program* touches it.
    Accesses from the allocator or libc (free writing its freelist, malloc
    reusing the chunk, memcpy) pass through, so the stop is a real bug."""

    def __init__(self, addr: int, block: dict):
        super().__init__(f"*(unsigned long*){addr}",
                         type=gdb.BP_WATCHPOINT, wp_class=gdb.WP_ACCESS, internal=True)
        self.silent = True
        self.addr = addr
        self.block = block

    def stop(self):
        try:
            frame = gdb.newest_frame()
        except gdb.error:
            return False
        if is_system_frame(frame) or _is_wrapper(frame):
            return False
        global GUARD_HIT
        b = self.block
        GUARD_HIT = {"kind": b["kind"], "addr": self.addr, **b["info"]}
        _print_guard_hit()
        return True


def _guard_count() -> int:
    return sum(len(b["wps"]) for b in _GUARD_BLOCKS)


def _guard_drop(block: dict) -> None:
    for wp in block["wps"]:
        if wp.is_valid():
            wp.delete()
    if block in _GUARD_BLOCKS:
        _GUARD_BLOCKS.remove(block)


def _guard_remove_base(base: int) -> None:
    for b in [b for b in _GUARD_BLOCKS if b["base"] == base]:
        _guard_drop(b)


def _guard_add(base: int, kind: str, info: dict, offsets: List[int]) -> None:
    """Guard `base` by watching 8 bytes at each offset. Hardware watchpoints
    cover 8 bytes each and there are only a few, so cover as much of this block
    as the budget allows and evict the oldest guarded blocks to make room --
    the most recently freed block is the one a use-after-free is most likely to
    touch, so it gets full coverage."""
    if GUARD != "on" or not base:
        return
    _guard_remove_base(base)
    want = offsets[:_GUARD_MAX]
    while _GUARD_BLOCKS and _guard_count() + len(want) > _GUARD_MAX:
        _guard_drop(_GUARD_BLOCKS[0])            # oldest first
    block = {"base": base, "kind": kind, "info": info, "wps": []}
    for off in want:
        if _guard_count() + len(block["wps"]) >= _GUARD_MAX and block["wps"]:
            break
        try:
            block["wps"].append(_GuardWP(base + off, block))
        except gdb.error:
            break
    if block["wps"]:
        _GUARD_BLOCKS.append(block)


def _guard_clear() -> None:
    for b in list(_GUARD_BLOCKS):
        _guard_drop(b)


def _guard_on_free(ev) -> None:
    """A block was freed: watch the whole block for a later read or write, so a
    use-after-free at any offset is caught (not just the first field)."""
    if GUARD != "on" or not ev.addr:
        return
    hist = TRACKER.history(ev.addr)
    a = hist[-1] if hist else None
    size = a.size if a else 8
    nslots = max(1, (min(size, _GUARD_MAX * 8) + 7) // 8)
    _guard_add(ev.addr, "uaf", {
        "size": a.size if a else None,
        "alloc_site": str(a.alloc.frames[0]) if a and a.alloc.frames else None,
        "free_site": str(ev.frames[0]) if ev.frames else None,
    }, [8 * i for i in range(nslots)])


def _guard_on_alloc(addr: int, size: int) -> None:
    """A block was handed out: stop guarding it as freed, and watch the 8 bytes
    just past it for a linear overflow."""
    if GUARD != "on" or not addr:
        return
    _guard_remove_base(addr)             # reused: no longer a freed block
    if size:
        _guard_add(addr + size, "overflow", {"size": size, "base": addr,
                                             "alloc_site": None}, [0])


def _print_guard_hit() -> None:
    from whydbg import analysis
    try:
        print("\n" + analysis.format_guard(GUARD_HIT))
    except Exception as e:  # never break the session over the guard report
        print(f"whydbg guard: {e}")


# -------------------------------------------------------------- run control

class quiet:
    """Suppress crash hints while whydbg itself re-runs the program."""

    def __enter__(self):
        global _QUIET
        if not _QUIET:
            self._saved = _param("suppress-cli-notifications")
            _set_param("suppress-cli-notifications", True)
            self._inferior_events = _param("print inferior-events")
            _set_param("print inferior-events", False)
            self._logging = _mute(True)
        _QUIET += 1

    def __exit__(self, *exc):
        global _QUIET
        _QUIET -= 1
        if not _QUIET:
            _unmute(self._logging)
            _set_param("suppress-cli-notifications", self._saved)
            _set_param("print inferior-events", self._inferior_events)


def _mute(on: bool) -> Optional[dict]:
    """Stop GDB from printing "Program received signal ..." during a re-run.

    The stop message bypasses `to_string` and logging redirects, but silent
    `catch signal` catchpoints replace it with nothing. One catchpoint per
    signal, so the hit count tells which one stopped the program."""
    if not on:
        return None
    names = list(CRASH_SIGNALS)
    cps = {}
    for name in names:
        try:
            before = {b.number for b in gdb.breakpoints()}
            gdb.execute(f"catch signal {name}", to_string=True)
            new = [b for b in gdb.breakpoints() if b.number not in before]
            if new:
                new[0].silent = True
                cps[name] = new[0]
        except gdb.error:
            pass
    return cps


def _unmute(cps: Optional[dict]) -> None:
    global LAST_SIGNAL
    for name, bp in (cps or {}).items():
        if not bp.is_valid():
            continue
        if bp.hit_count > 0 and name in CRASH_SIGNALS:
            LAST_SIGNAL = name  # the last stop of a re-run is the crash
        bp.delete()


def _param(name: str):
    try:
        return gdb.parameter(name)
    except (gdb.error, RuntimeError):
        return None


def _set_param(name: str, value) -> None:
    if value is None:
        return
    try:
        gdb.execute(f"set {name} {'on' if value is True else 'off' if value is False else value}",
                    to_string=True)
    except gdb.error:
        pass


def attached() -> bool:
    """Was the process attached (`gdb -p`, `attach`)? Never restart those: `run`
    would kill a server the user is debugging."""
    return bool(getattr(gdb.selected_inferior(), "was_attached", False))


def can_restart() -> bool:
    return connection_type() in ("native", "") and not attached()


def launch(run_args: Optional[str] = None) -> None:
    """Re-run the program from the beginning until it stops; its output is
    hidden (the user saw it on the first run). run_args, when given, is
    appended to `run` (arguments and `< file` redirection), for `why diff`."""
    tty = gdb.parameter("inferior-tty") or ""
    gdb.execute("set inferior-tty /dev/null", to_string=True)
    _drop_return_sites()
    try:
        gdb.execute(f"run {run_args}" if run_args else "run", to_string=True)
    finally:
        gdb.execute(f"set inferior-tty {tty}" if tty else "set inferior-tty", to_string=True)


STOP_ID = 0  # bumps on every stop; a cached report is valid while it is unchanged
ASAN_STOP = -1  # STOP_ID of a stop in AddressSanitizer's error hook


def crashed() -> bool:
    """Stopped by a crash signal, an AddressSanitizer report, or sitting on a
    core dump that a fatal signal terminated."""
    if LAST_SIGNAL in CRASH_SIGNALS or LAST_SIGNAL == "ASAN":
        return True
    return _core_crashed()


def _core_crashed() -> bool:
    """A loaded core dump whose terminating signal is a crash signal. Cores
    fire no stop event, so LAST_SIGNAL never gets set for them."""
    if connection_type() != "core":
        return False
    try:
        from whydbg import analysis
        return analysis.signal_info().get("name") in CRASH_SIGNALS
    except Exception:
        return False


LAST_REPORT: Optional[tuple] = None  # (STOP_ID, explain report)
_CORE_VERDICT_DONE = False  # printed the auto verdict for the loaded core already


def _on_stop(event) -> None:
    global LAST_SIGNAL, STOP_ID
    from whydbg import integrations
    integrations.setup()
    STOP_ID += 1
    LAST_SIGNAL = event.stop_signal if isinstance(event, gdb.SignalEvent) else None
    if ASAN_STOP == STOP_ID:
        LAST_SIGNAL = "ASAN"
    if _QUIET or HINTS == "off" or not crashed() or integrations.ACTIVE:
        return  # pwndbg/GEF show the verdict in their context panel
    _print_crash()


def _print_crash() -> None:
    try:
        from whydbg import analysis
        if HINTS == "line":
            print(analysis.crash_hint())
            return
        r = analysis.explain_crash(rerun=False)
        print("\n" + analysis.format_report(r))
    except Exception as e:  # never break the user's session over the auto verdict
        print(f"whydbg: {e}")


# readline counts prompt width, so wrap non-printing bytes in \001..\002
def _rl(seq: str) -> str:
    return f"\001{seq}\002" if seq else ""


def _arrow() -> str:
    """`➤` only where every layer that touches the prompt can encode it, else
    a plain `>`.

    GDB's `host-charset` can read UTF-8 while Python still writes the prompt
    through an ASCII locale (LANG=C): the `➤` then raises UnicodeEncodeError
    on every prompt and GDB drops the hook. So require the char to encode in
    GDB's host-charset *and* in Python's locale and stdout encodings; any one
    that cannot (or is unknown) falls back to `>`."""
    import locale
    encs = [locale.getpreferredencoding(False), getattr(sys.stdout, "encoding", None)]
    try:
        cs = gdb.execute("show host-charset", to_string=True)
        # "... is "auto; currently UTF-8"." -> take the word after "currently",
        # else the last quoted/trailing token.
        m = re.search(r"currently\s+([\w-]+)", cs) or re.search(r"([\w-]+)[\".\s]*$", cs.strip())
        encs.append(m.group(1) if m else None)
    except Exception:
        encs.append(None)
    for enc in encs:
        if not enc:
            return ">"
        try:
            "\u27a4".encode(enc)
        except (LookupError, UnicodeError):
            return ">"
    return "\u27a4"


def _prompt_hook(current):
    """whydbg's `why➤` prompt. Defers to pwndbg/GEF (and any prompt hook that
    was set before us) unless the user forced it on with `why prompt on`."""
    from whydbg import integrations
    _core_verdict_once()  # a core dump fires no stop event; catch it here (once)
    # auto: stand aside for pwndbg/GEF, or any prompt hook set before us.
    defer = PROMPT == "off" or (PROMPT == "auto" and
                                (integrations.ACTIVE or _PREV_PROMPT_HOOK is not None))
    if defer:
        return _PREV_PROMPT_HOOK(current) if _PREV_PROMPT_HOOK else None
    red = _rl("\033[1;31m") if (RED or BOLD) else ""
    rst = _rl("\033[0m") if RESET else ""
    return f"{red}why{rst}{_arrow()} "


# -------------------------------------------------------------- heap access

def connection_type() -> str:
    """native, core, remote, extended-remote (or '' when nothing is loaded)."""
    try:
        conn = gdb.selected_inferior().connection
    except AttributeError:  # GDB < 11
        return "native"
    return conn.type if conn is not None else ""


def is_live() -> bool:
    return bool(gdb.selected_inferior().pid) and connection_type() != "core"


def mappings() -> List[tuple]:
    """(start, end, perms, path) of every mapping: /proc for a local process,
    `info proc mappings` for gdbserver and other remote targets."""
    inf = gdb.selected_inferior()
    out = []
    if inf.pid and connection_type() == "native":
        try:
            with open(f"/proc/{inf.pid}/maps") as fh:
                for line in fh:
                    parts = line.split(None, 5)
                    lo, hi = parts[0].split("-")
                    out.append((int(lo, 16), int(hi, 16), parts[1],
                                parts[5].strip() if len(parts) > 5 else ""))
            return out
        except OSError:
            pass
    try:
        text = gdb.execute("info proc mappings", to_string=True)
    except gdb.error:
        return out
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 4 and f[0].startswith("0x"):
            try:
                lo, hi = int(f[0], 16), int(f[1], 16)
            except ValueError:
                continue
            perms = f[4] if len(f) > 4 and re.fullmatch(r"[r-][w-][x-][ps]", f[4]) else ""
            path = f[-1] if not f[-1].startswith("0x") and f[-1] != perms else ""
            out.append((lo, hi, perms, path))
    return out


def _heap_range() -> Optional[tuple]:
    for lo, hi, _perms, path in mappings():
        if path == "[heap]":
            return lo, hi
    # Core dumps: ask glibc where the heap is.
    try:
        base = int(gdb.parse_and_eval("mp_.sbrk_base"))
        top = int(gdb.parse_and_eval("main_arena.top"))
        if base and top:
            top_size = heapmod.u64(_read(top + 8, 8)) & ~heapmod.SIZE_BITS
            return base, top + top_size
    except (gdb.error, gdb.MemoryError):
        pass
    return None


def _libc_path() -> Optional[str]:
    for _lo, _hi, _perms, path in mappings():
        name = os.path.basename(path)
        if name.startswith("libc.so") or re.fullmatch(r"libc-2\.\d+\.so", name):
            return path
    for objfile in gdb.objfiles():
        name = os.path.basename(objfile.filename or "")
        if name.startswith("libc.so") or re.fullmatch(r"libc-2\.\d+\.so", name):
            return objfile.filename
    return None


def libc_flavor() -> str:
    """'musl', 'glibc' or '' (unknown). musl ships as ld-musl-<arch>.so.1 or
    libc.musl-<arch>.so.1; glibc as libc.so.6 / libc-2.NN.so."""
    names = [os.path.basename(p) for _lo, _hi, _perms, p in mappings() if p]
    names += [os.path.basename(o.filename or "") for o in gdb.objfiles()]
    for n in names:
        if n.startswith("ld-musl-") or n.startswith("libc.musl-"):
            return "musl"
    for n in names:
        if n.startswith("libc.so") or re.fullmatch(r"libc-2\.\d+\.so", n):
            return "glibc"
    return ""


_LAYOUT_CACHE: Dict[str, heapmod.Layout] = {}


def glibc_layout() -> heapmod.Layout:
    """The glibc version of the loaded libc (also a CTF challenge's own libc,
    found through its banner string), which decides the heap layout."""
    path = _libc_path()
    if not path:
        return heapmod.CURRENT
    if path in _LAYOUT_CACHE:
        return _LAYOUT_CACHE[path]
    ver = None
    try:
        with open(path, "rb") as fh:
            m = re.search(rb"release version (2)\.(\d+)", fh.read())
        if m:
            ver = (int(m.group(1)), int(m.group(2)))
    except OSError:
        pass
    if ver is None:
        try:
            ver = tuple(int(x) for x in gdb.parse_and_eval("(char*)__libc_version").string().split(".")[:2])
        except (gdb.error, ValueError):
            ver = heapmod.CURRENT.version
    layout = heapmod.Layout(ver)
    _LAYOUT_CACHE[path] = layout
    return layout


def _arena_from_symbols() -> Optional[heapmod.ArenaInfo]:
    try:
        ma = gdb.parse_and_eval("main_arena")
        top = int(ma["top"])
        fast = ma["fastbinsY"]
        flo, fhi = fast.type.range()
        fastbins = [int(fast[i]) for i in range(flo, fhi + 1)]
        bins = ma["bins"]
        blo, bhi = bins.type.range()
        bin_vals = [int(bins[i]) for i in range(blo, bhi + 1)]
        bins_addr = int(bins[0].address)
    except gdb.error:
        return None
    return heapmod.ArenaInfo(top, fastbins, bin_vals, bins_addr)


_ARENA_ADDR: Dict[tuple, int] = {}


def _arena_by_search(rng: tuple, layout: heapmod.Layout) -> Optional[heapmod.ArenaInfo]:
    """Find main_arena in libc's writable data: no debug symbols needed."""
    maps = mappings()
    libc = _libc_path()
    regions = []
    for i, (lo, hi, perms, path) in enumerate(maps):
        if path == libc and "w" in perms:
            regions.append((lo, hi))
            # .bss continues in the anonymous mapping right after
            if i + 1 < len(maps) and not maps[i + 1][3] and maps[i + 1][0] == hi:
                regions.append(maps[i + 1][:2])
    words_needed = (layout.arena_top_offset + 16 + (2 * heapmod.NBINS - 2) * 8) // 8 + 4
    key = (libc, rng[0])
    for lo, hi in regions:
        if key in _ARENA_ADDR and not lo <= _ARENA_ADDR[key] < hi:
            continue
        try:
            raw = _read(lo, hi - lo)
        except gdb.MemoryError:
            continue
        words = list(struct.unpack("<%dQ" % (len(raw) // 8), raw[:len(raw) // 8 * 8]))
        addr = _ARENA_ADDR.get(key)
        if addr is None:
            addr = heapmod.find_arena(words, lo, rng[0], rng[1], layout)
        if addr is None:
            continue
        _ARENA_ADDR[key] = addr
        i = (addr - lo) // 8
        return heapmod.arena_from_words(words[i:i + words_needed], addr, layout)
    return None


def _arena(rng: Optional[tuple] = None, layout: Optional[heapmod.Layout] = None) -> Optional[heapmod.ArenaInfo]:
    """main_arena from libc debug symbols, else found by searching libc's data."""
    a = _arena_from_symbols()
    if a is not None or rng is None:
        return a
    try:
        return _arena_by_search(rng, layout or glibc_layout())
    except (gdb.error, struct.error):
        return None


def current_heap() -> heapmod.Heap:
    if libc_flavor() == "musl":
        # musl's allocator (mallocng) is nothing like glibc's; parsing its heap
        # as glibc yields garbage. Skip it so the allocator-independent verdicts
        # stand and `why trace` (which hooks malloc/free) still works.
        raise gdb.GdbError("whydbg: heap introspection is glibc-only; this is "
                           "musl libc. `why trace` still works.")
    rng = _heap_range()
    if rng is None:
        raise gdb.GdbError("whydbg: no [heap] mapping (process not running, or no malloc yet)")
    global LAST_ARENA
    layout = glibc_layout()
    LAST_ARENA = _arena(rng, layout)
    return heapmod.parse_heap(_read, rng[0], rng[1], LAST_ARENA, layout)


LAST_ARENA: Optional[heapmod.ArenaInfo] = None


# ---------------------------------------------------------------- formatting

RED, GREEN, YELLOW, DIM, RESET = "\033[31m", "\033[32m", "\033[33m", "\033[2m", "\033[0m"
BOLD, CYAN, MAGENTA = "\033[1m", "\033[36m", "\033[35m"
if os.environ.get("NO_COLOR") or not os.isatty(1):  # https://no-color.org, pipes, CI logs
    RED = GREEN = YELLOW = DIM = RESET = BOLD = CYAN = MAGENTA = ""


def note(text: str) -> None:
    """Progress line, dimmed so the verdict stands out."""
    print(f" {CYAN}▸{RESET} {DIM}{text}{RESET}")


def _color(state: str) -> str:
    return {"in-use": GREEN, "free": YELLOW, "top": DIM}.get(state, "")


def _fmt_chunk(c: heapmod.Chunk) -> str:
    bins = " ".join(c.bins)
    owner = ""
    a = TRACKER.current(c.user)
    if a is not None and a.addr == c.user:
        owner = f"  <- #{a.alloc.seq} {a.alloc.site}"
    return (f"{_color(c.state)}0x{c.addr:012x}  size=0x{c.size:<6x} {c.state:<6}{RESET}"
            f" {bins}{owner}")


def cmd_heap(as_json: bool) -> None:
    h = current_heap()
    if as_json:
        print(json.dumps(h.to_dict()))
        return
    print(f"heap 0x{h.start:x}-0x{h.end:x}  chunks={len(h.chunks)}  "
          f"{h.layout.name}, arena={'main_arena' if h.arena_parsed else 'not found'}")
    for c in h.chunks:
        print(_fmt_chunk(c))
    for i in h.issues:
        print(f"{RED}! 0x{i.addr:x}: {i.message}{RESET}")


def explain(addr: int) -> dict:
    """Facts about one address, shared by the text command and future MCP tools."""
    out: dict = {"addr": addr, "chunk": None, "history": [], "anomalies": list(TRACKER.anomalies)}
    try:
        c = current_heap().find(addr)
    except gdb.GdbError:
        c = None
    if c is not None:
        out["chunk"] = c.to_dict()
        out["offset"] = addr - c.user
    out["history"] = [a.to_dict() for a in TRACKER.history(addr)]
    return out


def cmd_chunk(expr: str, as_json: bool) -> None:
    addr = int(gdb.parse_and_eval(expr)) & 0xFFFFFFFFFFFFFFFF
    info = explain(addr)
    if as_json:
        print(json.dumps(info))
        return
    print(f"address 0x{addr:x}")
    c = info["chunk"]
    if c:
        print(f"  chunk 0x{c['addr']:x} size=0x{c['size']:x} state={c['state']}"
              f"{' ' + ' '.join(c['bins']) if c['bins'] else ''}  (offset {info['offset']:+d} into user data)")
    else:
        print("  not inside the main heap")
    hist = TRACKER.history(addr)
    if not hist:
        print("  no recorded allocation (run `why track on` before `run`)")
        return
    for a in hist:
        print(f"  #{a.alloc.seq:<5} {a.alloc.kind}({a.size}) = 0x{a.addr:x}   {a.alloc.site}")
        if a.free:
            print(f"  #{a.free.seq:<5} {a.free.kind}(0x{a.addr:x})         {a.free.site}")
    last = hist[-1]
    if len(hist) > 1 and any(not x.live for x in hist[:-1]):
        stale = [x for x in hist[:-1] if not x.live]
        print(f"{RED}  ! this memory was freed at #{stale[-1].free.seq} and reused by "
              f"#{last.alloc.seq}: any pointer kept from #{stale[-1].alloc.seq} is dangling "
              f"(use-after-free){RESET}")
    elif not last.live:
        print(f"{RED}  ! freed at #{last.free.seq} and not reallocated: access here is use-after-free{RESET}")


def cmd_events(n: int) -> None:
    for ev in TRACKER.events[-n:]:
        size = f"({ev.size})" if ev.size is not None else ""
        print(f"#{ev.seq:<5} {ev.kind:<7}{size:<8} 0x{ev.addr:x}  {ev.site}")
    for a in TRACKER.anomalies:
        print(f"{RED}! {a['message']}{RESET}")


# ------------------------------------------------------------------ commands

class WhyCommand(gdb.Command):
    """whydbg: ask your debugger why the program crashed.

    why            the verdict, instantly (same as `why explain`)
    why is <expr>  why is this value what it is? reverse to the writes that set
                   it (any lvalue; needs `why record on`). `why <expr>` works
                   too, but use `why is p` for a name GDB reads as a subcommand
    why trace      re-run with heap tracking to find the bad write
    why guard on   catch a use-after-free or overflow live, before the crash
    why fix        suggest a source change that would stop this crash
    why cheat      one-screen cheat sheet of the commands worth knowing
    why record on  turn on execution history, before the crash
    why rewind     reverse-execute the recorded run to the bad write (no re-run)
    why tui        browse the crash and the heap in a full-screen view
    why heap, why chunk <addr>, why events, why report, ..."""

    def __init__(self):
        super().__init__("why", gdb.COMMAND_USER, prefix=True)

    def invoke(self, arg, from_tty):
        expr = arg.strip()
        if expr:
            # `why <expr>` / `why is <expr>`: ask why a value is what it is --
            # reverse-execute the recording to the writes that set it. Use the
            # `is` form for a one-letter name like `p`, which GDB would otherwise
            # read as an abbreviated subcommand (`why p` -> `why prompt`).
            if expr == "is":
                raise gdb.GdbError("usage: why is <expr>  (e.g. `why is len`)")
            if expr.startswith("is "):
                expr = expr[3:].strip()
            from whydbg import rewind
            print(rewind.format_expr(rewind.why_expr(expr)))
            return
        gdb.execute("why explain", from_tty)


class WhyTrack(gdb.Command):
    """why track [on|off|clear]: record heap calls with their call sites."""

    def __init__(self):
        super().__init__("why track", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        arg = arg.strip() or "on"
        if arg == "on":
            track_on()
            print("whydbg: tracking malloc/calloc/realloc/free")
        elif arg == "off":
            track_off()
            print("whydbg: tracking off")
        elif arg == "clear":
            TRACKER.clear()
        else:
            raise gdb.GdbError("usage: why track [on|off|clear]")


class WhyHeap(gdb.Command):
    """why heap [--json]: list chunks of the main heap."""

    def __init__(self):
        super().__init__("why heap", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        cmd_heap("--json" in arg.split())


class WhyChunk(gdb.Command):
    """why chunk <expr> [--json]: explain the heap memory at an address."""

    def __init__(self):
        super().__init__("why chunk", gdb.COMMAND_USER, gdb.COMPLETE_EXPRESSION)

    def invoke(self, arg, from_tty):
        as_json = bool(re.search(r"(^|\s)--json(\s|$)", arg))
        expr = re.sub(r"(^|\s)--json(\s|$)", " ", arg).strip()
        if not expr:
            raise gdb.GdbError("usage: why chunk <expr> [--json]")
        try:
            cmd_chunk(expr, as_json)
        except gdb.error as e:
            raise gdb.GdbError(str(e))


class WhyEvents(gdb.Command):
    """why events [N]: show the last N heap events (default 20)."""

    def __init__(self):
        super().__init__("why events", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        arg = arg.strip()
        try:
            n = int(arg) if arg else 20
        except ValueError:
            raise gdb.GdbError(f"why events: expected a count, got `{arg}`")
        cmd_events(n)


def _split_flags(arg: str):
    words = gdb.string_to_argv(arg)
    flags = {w for w in words if w.startswith("--")}
    rest = [w for w in words if not w.startswith("--")]
    return flags, rest


def _hexify(o):
    """JSON for agents: keep ints, but it is easier to read addresses as hex strings."""
    return json.dumps(o, default=str)


def _nothing_crashed_note() -> str:
    """Shown instead of a raw GdbError when there is no crash to explain. A bug
    that does not kill the program is the common case whydbg must not fall
    silent on."""
    if not is_live():
        return ("whydbg: no program is running and no core is loaded. `run` it (or load a "
                "core), and `why` names the crash.")
    return ("whydbg: nothing has crashed yet. If a bug is not killing the program -- a "
            "use-after-free that reads still-mapped memory, an overflow into a live "
            "neighbour -- it will not raise a signal. Turn on `why guard on` and reproduce: "
            "it catches the bad access live, before (or without) any crash.")


class WhyExplain(gdb.Command):
    """why explain [--json]: why the program crashed, from the stopped process alone.

    Instant: reads registers, locals and the glibc heap; never re-runs the
    program. `why trace` re-runs it to find where memory was allocated, freed
    and overwritten."""

    def __init__(self):
        super().__init__("why explain", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        from whydbg import analysis
        flags, _ = _split_flags(arg)
        if not crashed():
            print(_nothing_crashed_note())
            return
        r = analysis.explain_crash(rerun=False)
        print(_hexify(r) if "--json" in flags else analysis.format_report(r))


class WhyTrace(gdb.Command):
    """why trace [--json]: re-run the program with heap tracking and watchpoints.

    Finds where the bad memory was allocated, freed and overwritten. Runs the
    program again from the start (GDB disables ASLR, so addresses repeat)."""

    def __init__(self):
        super().__init__("why trace", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        from whydbg import analysis
        flags, _ = _split_flags(arg)
        if is_live() and not can_restart():
            why = "attached" if attached() else f"a {connection_type()} target"
            if not crashed():
                # Not crashed yet: trace forward from here instead of re-running
                track_on()
                print(f"whydbg: this process is {why}, so it is not restarted. Heap tracking "
                      f"is on from now: `continue`, make it crash, then `why` (blocks "
                      f"allocated before now have no history).")
                return
            r = analysis.explain_crash(rerun=False)
            print(_hexify(r) if "--json" in flags else analysis.format_report(r))
            if "--json" not in flags and not TRACKER.events:
                print(f"   {YELLOW}note:{RESET} this process is {why}: whydbg does not restart it. "
                      f"To trace, start it again, attach, run `why trace` before it crashes "
                      f"(tracking then starts at once) and `continue`.")
            return
        try:
            r = analysis.explain_crash(rerun=True)
        except gdb.GdbError:
            # The re-run finished without crashing: a bug that does not raise a
            # signal. Point at the guard instead of leaking a raw error.
            print(_nothing_crashed_note())
            return
        print(_hexify(r) if "--json" in flags else analysis.format_report(r))


def _whyguard_lib() -> str:
    """Compile the whyguard LD_PRELOAD allocator (shipped as whyguard.c next to
    this plugin) to a cached .so and return its path. Built with -g so whydbg can
    read its exported registry as typed values. Raises gdb.GdbError with a manual
    command if there is no C compiler."""
    import shutil
    import subprocess
    src = os.path.join(os.path.dirname(__file__), "whyguard.c")
    if not os.path.exists(src):
        raise gdb.GdbError(f"whydbg: whyguard.c not found next to the plugin ({src})")
    cache = os.path.join(os.path.expanduser("~/.cache"), "whydbg")
    os.makedirs(cache, exist_ok=True)
    so = os.path.join(cache, "whyguard.so")
    if not os.path.exists(so) or os.path.getmtime(so) < os.path.getmtime(src):
        cc = shutil.which("cc") or shutil.which("gcc")
        if not cc:
            raise gdb.GdbError(
                "whydbg: no C compiler (cc/gcc) to build the whyguard preload. Build it once:\n"
                f"  cc -g -shared -fPIC -O2 -o {so} {src}\n"
                f"then in GDB:  set environment LD_PRELOAD={so}")
        p = subprocess.run([cc, "-g", "-shared", "-fPIC", "-O2", "-o", so, src],
                           capture_output=True, text=True)
        if p.returncode != 0:
            raise gdb.GdbError("whydbg: could not build whyguard.so:\n" + (p.stderr or "")[:400])
    return so


class WhyGuard(gdb.Command):
    """why guard [on|off|preload]: catch a use-after-free or heap overflow live,
    the instant the program touches the wrong memory -- before the crash, or when
    there would never be one.

    No ASan and no rebuild: it works on the binary you already have.

    `why guard on` watches recently-freed blocks (a later read or write =
    use-after-free) and the bytes just past live blocks (a write = overflow) with
    hardware watchpoints, and stops at the bad access, naming the block's allocate
    and free sites. Turn it on, then `continue`. Hardware watchpoints are few, so
    it guards a rolling window of the most recent blocks.

    `why guard preload` arms a stronger, allocator-level guard for the next run:
    an LD_PRELOAD allocator gives every block its own guard page (overflow faults
    at once) and quarantines freed blocks (use-after-free faults). It catches a
    bug at ANY offset, not just the few a watchpoint covers. Page-granular and
    slower -- a debugging aid. `why guard preload off` restores the normal
    allocator."""

    def __init__(self):
        super().__init__("why guard", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        global GUARD
        a = arg.strip().lower()
        if a in ("", "status"):
            extra = f" ({len(_GUARD_BLOCKS)} blocks, {_guard_count()} watchpoints)" if GUARD == "on" else ""
            print(f"whydbg guard: {GUARD}{extra}")
            return
        if a in ("preload", "preload on"):
            so = _whyguard_lib()
            gdb.execute(f"set environment LD_PRELOAD={so}")
            print(f"whydbg guard: preload armed ({so}).\n"
                  "Every allocation now gets its own guard page, and freed blocks are "
                  "quarantined, so a use-after-free or overflow faults at the access and "
                  "whydbg names it -- no rebuild. Page-granular and slower than the normal "
                  "allocator (a debugging aid, not full ASan). Now `run` the program.")
            return
        if a == "preload off":
            gdb.execute("unset environment LD_PRELOAD")
            print("whydbg guard: preload off (LD_PRELOAD unset). `run` again for the normal allocator.")
            return
        if a == "on":
            track_on()
            GUARD = "on"
            tail = ("`continue` and let it run." if is_live()
                    else "now `run` the program (or `continue`).")
            print(f"whydbg guard: on -- fully watching recently freed blocks (up to "
                  f"{_GUARD_MAX} hardware watchpoints) and overflow redzones. {tail}")
            return
        if a == "off":
            GUARD = "off"
            _guard_clear()
            print("whydbg guard: off")
            return
        raise gdb.GdbError("usage: why guard [on|off|preload|preload off]")


class WhyFix(gdb.Command):
    """why fix: suggest a source change that would stop this crash.

    A candidate, not a guaranteed patch -- whydbg prints it and never edits a
    file. It turns the verdict into the smallest fix for the bug kind (guard a
    NULL pointer, null a freed one, bound a write, validate an assertion...),
    with the real variable names where they can be read from the frame."""

    def __init__(self):
        super().__init__("why fix", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        from whydbg import analysis, fix
        if not crashed():
            # The guard may have caught a use-after-free or overflow live, before
            # any crash -- fix that, not "nothing has crashed".
            kind = {"uaf": "use-after-free", "overflow": "heap-overflow"}.get(
                (GUARD_HIT or {}).get("kind"))
            if kind:
                r = {"verdict": {"kind": kind}, "crash_site": analysis._guard_access_site() or {},
                     "crash_line": None, "pointers": [], "stack_arrays": []}
                print(fix.format_fix(fix.suggest_fix(r)))
                return
            print(_nothing_crashed_note())
            return
        r = analysis.explain_crash(rerun=False)
        print(fix.format_fix(fix.suggest_fix(r)))


class WhyCheat(gdb.Command):
    """why cheat: a one-screen cheat sheet of the commands worth knowing.

    The shortest form of the common GDB commands (the full names keep working),
    the one-word aliases whydbg adds, and whydbg's own `why ...` commands."""

    def __init__(self):
        super().__init__("why cheat", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        def row(cmd, what):
            return f"   {BOLD}{cmd:<18}{RESET}{DIM}{what}{RESET}"
        out = [
            "",
            f"{CYAN}{BOLD} whydbg cheat sheet {RESET}{DIM}-- short forms; the long GDB commands still work{RESET}",
            "",
            f"{BOLD} run & step{RESET}",
            row("r / run", "start the program"),
            row("b <loc>", "breakpoint (break); b main, b file.c:20"),
            row("c / n / s", "continue / next line / step into"),
            row("fin", "finish the current function (finish)"),
            row("bt", "backtrace; bt full for locals too"),
            "",
            f"{BOLD} inspect{RESET}  {DIM}(whydbg adds the one-word names){RESET}",
            row("p <expr>", "print a value (print)"),
            row("regs", "registers  (= info registers, i r)"),
            row("locals", "locals in this frame  (= info locals)"),
            row("args", "function arguments  (= info args)"),
            row("maps", "memory map  (= info proc mappings)"),
            row("x/8xg <addr>", "dump 8 giant words as hex"),
            row("disas <fn>", "disassemble (disas main)"),
            "",
            f"{BOLD} why -- the crash{RESET}",
            row("why", "name the bug, from the stopped process"),
            row("why fix", "suggest the source change that stops it"),
            row("why is <e>", "reverse-execute to why <e> is what it is"),
            row("why trace", "re-run with heap tracking + watchpoints"),
            row("why guard on", "catch a use-after-free / overflow live"),
            row("why guard preload", "guard-page allocator: catch it at any offset, no rebuild"),
            row("why record on", "history on, then `why rewind` after a crash"),
            row("why cheat", "this sheet; `why` alone lists every subcommand"),
        ]
        print("\n".join(out))


class WhyRecord(gdb.Command):
    """why record [on|full|btrace|off|status]: turn on execution history.

    With history on before the program crashes, `why rewind` reverse-executes
    the same run to the exact writes that corrupted memory -- no re-run, and
    sound on nondeterministic bugs. `full` (the default) is software and works
    on any architecture; `btrace` uses hardware trace (Intel PT, x86) and is
    far cheaper. Start it before `run`, e.g. `break main`, `run`, `why record
    on`, `continue`."""

    def __init__(self):
        super().__init__("why record", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        from whydbg import rewind
        a = (arg.strip() or "on").lower()
        if a == "status":
            m = rewind.mode()
            print(f"whydbg: execution history is {m or 'off'}")
            return
        if a == "off":
            rewind.record_off()
            print("whydbg: execution history off")
            return
        if a not in ("on", "full", "btrace"):
            raise gdb.GdbError("usage: why record [on|full|btrace|off|status]")
        started = rewind.record_on("btrace" if a == "btrace" else "full")
        extra = " (btrace unavailable here; using software record)" if (
            a == "btrace" and started == "full") else ""
        print(f"whydbg: recording ({started}){extra}. Let it crash, then `why rewind`.")
        if started == "full":
            print(f"   {DIM}note: software record replays every instruction, so turning it on "
                  f"close to the suspect code beats recording a big init loop; a multi-megabyte "
                  f"memset/memcpy under record is slow and can crash some GDB builds. On x86, "
                  f"`why record btrace` uses hardware trace and is immune.{RESET}")


class WhyRewind(gdb.Command):
    """why rewind [--json]: reverse-execute the recorded run to the writes that
    corrupted the crashed memory.

    Needs execution history (`why record on` before the crash). Unlike `why
    trace`, it does not re-run: it walks the one real run backwards, so it is
    exact even when the bug is nondeterministic."""

    def __init__(self):
        super().__init__("why rewind", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        from whydbg import analysis, rewind
        flags, _ = _split_flags(arg)
        if not rewind.active():
            raise gdb.GdbError(
                "whydbg: no execution history. Start the program, run `why record on` "
                "before it crashes, `continue`, then `why rewind`.")
        r = analysis.explain_crash(rerun=False)
        res = rewind.rewind(r)
        print(_hexify(res) if "--json" in flags else rewind.format_rewind(res))


class WhyAsk(gdb.Command):
    """why ask [--agent claude|codex] [--new] [--write] [question]: ask Claude Code or Codex.

    The agent gets whydbg's report and the backtrace, reads the sources in
    the working directory, and runs GDB commands in this session itself. It
    only inspects unless --write is given (then it may run, step and change
    memory). Ask again to follow up in the same conversation; --new starts
    over. Picks `claude`, then `codex`, unless --agent or $WHYDBG_AGENT says
    otherwise. The question and the crash state are sent to that agent's
    provider."""

    def __init__(self):
        super().__init__("why ask", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        from whydbg import agent
        opts = {"agent": None, "new": False, "write": False}
        rest = arg.strip()
        while rest.startswith("--"):
            word, _, rest = rest.partition(" ")
            rest = rest.lstrip()
            if word in ("--new", "--write"):
                opts[word[2:]] = True
            elif word.startswith("--agent="):
                opts["agent"] = word.split("=", 1)[1]
            elif word == "--agent":
                opts["agent"], _, rest = rest.partition(" ")
                rest = rest.lstrip()
            else:
                raise gdb.GdbError(f"why ask: unknown option {word}")
        if opts["agent"] and opts["agent"] not in agent.AGENTS:
            raise gdb.GdbError(f"why ask: --agent is one of {', '.join(agent.AGENTS)}")
        agent.ask(rest, **opts)


class WhyFunc(gdb.Command):
    """why func [--trace] [--c] [--json] [function|address]: the function as it ran.

    Each line (or instruction, without source) with the values it produced
    and what each pointer was: which heap block, from which allocation site,
    freed or not. Instant: values at the crash. --trace re-runs and records
    the call that crashed instruction by instruction: how often each line
    ran, the branches taken, the memory touched. Stripped code is shown as
    instructions, with function bounds from .eh_frame. --c asks Claude Code
    or Codex to rewrite it as C from that evidence."""

    def __init__(self):
        super().__init__("why func", gdb.COMMAND_USER, gdb.COMPLETE_SYMBOL)

    def invoke(self, arg, from_tty):
        from whydbg import funcview
        funcview.run(arg)


class WhyStruct(gdb.Command):
    """why struct [--json] <address|pointer>: the layout of a heap object, from memory.

    The blocks from the same allocation site (or of the same size) are taken
    as one type; each 8-byte slot is classified by what the instances hold:
    function pointer, pointer to a block of the same type (a list), pointer
    to a string, integer, text. After `why func --trace`, the instructions
    that read and wrote each field are listed too. Prints a C declaration;
    `why export` hands it to IDA, Binary Ninja and Ghidra."""

    def __init__(self):
        super().__init__("why struct", gdb.COMMAND_USER, gdb.COMPLETE_EXPRESSION)

    def invoke(self, arg, from_tty):
        from whydbg import structs
        structs.run(arg)


class WhyExport(gdb.Command):
    """why export ida|binja|ghidra|json [path]: what whydbg learned, as a script for your disassembler.

    The verdict and the cause chain as comments at their instructions, every
    instruction the recorded call ran highlighted with its hit count and the
    values it produced (`why func --trace` first), and the struct layouts
    recovered from the heap (`why struct`) added as types. File addresses:
    the script rebases itself to wherever the tool loaded the binary."""

    def __init__(self):
        super().__init__("why export", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        from whydbg import export
        export.run(arg)


class WhyDiff(gdb.Command):
    """why diff [run arguments]: why this input crashed and another did not.

    Records the crashing function on two runs - this crash, and the program
    re-run with the arguments and `< file` redirection given after `why diff`
    - and compares them: where control flow first split, which lines ran in
    only one run, and the values that differed. Re-runs the program."""

    def __init__(self):
        super().__init__("why diff", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        from whydbg import diffview
        diffview.run(arg)


class WhyExploit(gdb.Command):
    """why exploit [path] [--force] [--c] [--json]: a pwntools exploit draft.

    Turns what whydbg found into a runnable exploit.py skeleton: checksec and
    what it allows, the offset to the saved return address (from the cyclic
    pattern), or, for a heap bug, the poisoned free list and the malloc
    request that returns a chosen address. The gaps are marked TODO. --c asks
    Claude Code or Codex to finish and test it. A draft, not a finished
    exploit."""

    def __init__(self):
        super().__init__("why exploit", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        from whydbg import pwndraft
        pwndraft.run(arg)


class WhyTaint(gdb.Command):
    """why taint <expr> | --input [offset]: follow data, both ways.

    Backward (`why taint <expr>`): where the value or memory last came from -
    the instruction that wrote it (re-running with a watchpoint for a tracked
    heap address), what it is (controlled? a pointer to what?), and everywhere
    the same bytes sit. Forward (`why taint --input`): which registers, the
    program counter and the crash values came from the input, and at which
    offset; `why taint --input N` finds everywhere the input's byte N reached."""

    def __init__(self):
        super().__init__("why taint", gdb.COMMAND_USER, gdb.COMPLETE_EXPRESSION)

    def invoke(self, arg, from_tty):
        from whydbg import taint
        try:
            taint.run(arg)
        except gdb.error as e:
            raise gdb.GdbError(str(e))


class WhyWhoWrote(gdb.Command):
    """why who-wrote <expr> [--json]: re-run and list every write to an address."""

    def __init__(self):
        super().__init__("why who-wrote", gdb.COMMAND_USER, gdb.COMPLETE_EXPRESSION)

    def invoke(self, arg, from_tty):
        from whydbg import analysis
        flags, rest = _split_flags(arg)
        if not rest:
            raise gdb.GdbError("usage: why who-wrote <expr> [--json]")
        try:
            addr = int(gdb.parse_and_eval(" ".join(rest))) & 0xFFFFFFFFFFFFFFFF
        except gdb.error as e:
            raise gdb.GdbError(str(e))
        r = analysis.who_wrote(addr)
        if "--json" in flags:
            print(_hexify(r))
            return
        if not r.get("ok"):
            print(f"whydbg: {r.get('error')}")
            return
        for w in r["writes"]:
            old = "?" if w["old"] is None else f"0x{w['old']:x}"
            tag = " (allocator)" if w["allocator"] else ""
            print(f"after #{w['after_seq']:<5} 0x{w['addr']:x}: {old} -> 0x{w['new']:x}  "
                  f"{analysis._site(w['site'])} via {w['via']}{tag}")
        if not r["writes"]:
            print("no writes after the allocation")


class WhySummary(gdb.Command):
    """why summary [--json]: compact heap summary for people and agents."""

    def __init__(self):
        super().__init__("why summary", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        from whydbg import analysis
        flags, _ = _split_flags(arg)
        r = analysis.heap_summary()
        if "--json" in flags:
            print(_hexify(r))
            return
        print(f"heap 0x{r['heap']['start']:x}-0x{r['heap']['end']:x}  chunks={r['heap']['chunks']}")
        for k, v in r["states"].items():
            print(f"  {k:<7} {v['count']:>5} chunks {v['bytes']:>9} bytes")
        for k, v in r["bins"].items():
            print(f"  {k}: {v}")
        for s in r["top_live_sites"]:
            print(f"  live {s['bytes']:>8} bytes in {s['count']:>4} blocks  {s['site']}")
        for i in r["issues"]:
            print(f"{RED}! 0x{i['addr']:x}: {i['message']}{RESET}")
        for a in r["anomalies"]:
            print(f"{RED}! {a['message']}{RESET}")


class WhyGraph(gdb.Command):
    """why graph <expr> [--json] [--depth=N]: objects reachable from a variable."""

    def __init__(self):
        super().__init__("why graph", gdb.COMMAND_USER, gdb.COMPLETE_EXPRESSION)

    def invoke(self, arg, from_tty):
        from whydbg import analysis
        flags, rest = _split_flags(arg)
        depth = 3
        for f in flags:
            if f.startswith("--depth="):
                val = f.split("=", 1)[1]
                try:
                    depth = int(val)
                except ValueError:
                    raise gdb.GdbError(f"why graph: --depth= expects a number, got `{val}`")
        if not rest:
            raise gdb.GdbError("usage: why graph <expr> [--json] [--depth=N]")
        try:
            g = analysis.object_graph(" ".join(rest), depth=depth)
        except gdb.error as e:
            raise gdb.GdbError(str(e))
        if "--json" in flags:
            print(_hexify(g))
            return
        for n in g["nodes"]:
            print(f"{n['id']} {n['type']} [{n['status']}]")
            for fl in n["fields"]:
                bad = "" if fl.get("valid", True) else f"  {RED}<- not code{RESET}"
                print(f"    .{fl['name']} = {fl['value']}{bad}")
        for e in g["edges"]:
            print(f"  {e['from']} --{e['label']}--> {e['to']}")


class WhyReport(gdb.Command):
    """why report [path] [--trace]: write an HTML memory map + timeline (default whydbg-report.html)."""

    def __init__(self):
        super().__init__("why report", gdb.COMMAND_USER, gdb.COMPLETE_FILENAME)

    def invoke(self, arg, from_tty):
        from whydbg import analysis
        flags, rest = _split_flags(arg)
        path = analysis.write_report(rest[0] if rest else "whydbg-report.html",
                                     rerun="--trace" in flags)
        print(f"whydbg: report written to {path}")


class WhyTui(gdb.Command):
    """why tui [--trace]: full-screen terminal view of the crash.

    Cause chain, heap map over time, events and details. Arrow keys move
    through time, n/p jump between cause-chain steps, q returns to GDB."""

    def __init__(self):
        super().__init__("why tui", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        from whydbg import analysis, tui
        flags, _ = _split_flags(arg)
        data = analysis.report_data(rerun="--trace" in flags)
        tui.show(data)


class WhyHints(gdb.Command):
    """why hints [full|line|off]: what whydbg prints by itself when the program crashes.

    full (default) prints the whole verdict, line prints a one-line summary, off
    prints nothing (type `why` yourself). With pwndbg or GEF loaded the verdict
    shows in their context panel instead, and this setting is not used."""

    def __init__(self):
        super().__init__("why hints", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        global HINTS
        a = arg.strip().lower()
        if a in ("", "on", "full"):
            HINTS = "full"
        elif a in ("line", "off"):
            HINTS = a
        else:
            raise gdb.GdbError("usage: why hints [full|line|off]")
        print(f"whydbg: auto verdict on crash = {HINTS}")


class WhyPrompt(gdb.Command):
    """why prompt [auto|on|off]: the whydbg prompt.

    auto (default) uses it only in plain GDB and leaves pwndbg's or GEF's
    prompt alone; on forces it everywhere; off keeps GDB's `(gdb)`."""

    def __init__(self):
        super().__init__("why prompt", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        global PROMPT
        a = arg.strip().lower()
        if a not in ("", "auto", "on", "off"):
            raise gdb.GdbError("usage: why prompt [auto|on|off]")
        PROMPT = a or "auto"
        print(f"whydbg: prompt = {PROMPT}")


def _on_new_objfile(_event=None) -> None:
    from whydbg import asan
    asan.arm()
    # Loading a core dump fires new_objfile, never a stop event, so this is the
    # one chance to print the verdict automatically for a postmortem core. The
    # core may not be fully readable mid-load, so defer the check to the prompt.
    global _CORE_VERDICT_DONE
    if connection_type() != "core":
        _CORE_VERDICT_DONE = False  # a fresh program: re-arm for a later core
        return
    if _CORE_VERDICT_DONE or _QUIET or HINTS == "off":
        return
    try:
        gdb.post_event(_core_verdict_once)
    except Exception:
        pass


def _core_verdict_once() -> None:
    global _CORE_VERDICT_DONE
    from whydbg import integrations
    if (_CORE_VERDICT_DONE or _QUIET or HINTS == "off"
            or integrations.ACTIVE or connection_type() != "core"
            or not _core_crashed()):
        return
    _CORE_VERDICT_DONE = True
    _print_crash()


def register() -> None:
    global _PREV_PROMPT_HOOK
    gdb.events.stop.connect(_on_stop)
    gdb.events.new_objfile.connect(_on_new_objfile)
    _PREV_PROMPT_HOOK = gdb.prompt_hook  # chain, so pwndbg/GEF keep their prompt
    gdb.prompt_hook = _prompt_hook
    WhyCommand()
    WhyTrack()
    WhyHeap()
    WhyChunk()
    WhyEvents()
    WhyExplain()
    WhyTrace()
    WhyGuard()
    WhyFix()
    WhyCheat()
    WhyRecord()
    WhyRewind()
    WhyWhoWrote()
    WhyAsk()
    WhyFunc()
    WhyStruct()
    WhyExport()
    WhyExploit()
    WhyDiff()
    WhyTaint()
    WhySummary()
    WhyGraph()
    WhyReport()
    WhyTui()
    WhyHints()
    WhyPrompt()
    try:  # `whydbg explain` works too
        gdb.execute("alias whydbg = why", to_string=True)
    except gdb.error:
        pass
    _install_aliases()


# Two-letter shortcuts for the commands typed most. A name already taken (by
# GDB, pwndbg, GEF or the user) is left alone, so whydbg never clobbers it.
_ALIASES = {
    "wx": "why explain", "wt": "why trace", "wr": "why rewind",
    "wrec": "why record", "wh": "why heap", "wc": "why chunk",
    "we": "why events", "wk": "why track", "wf": "why func",
    "ws": "why struct", "wa": "why ask", "wu": "why tui", "wg": "why graph",
}

# One-word names for the inspection commands GDB only offers behind `info `.
# These add to GDB -- `info registers`, `i r` and the rest keep working for
# anyone who prefers them -- and a name already taken is left alone.
_GDB_ALIASES = {
    "regs": "info registers",
    "locals": "info locals",
    "args": "info args",
    "maps": "info proc mappings",
}


def _install_aliases() -> None:
    for short, full in {**_ALIASES, **_GDB_ALIASES}.items():
        try:
            gdb.execute(f"help {short}", to_string=True)
            continue  # name already exists (GDB/pwndbg/GEF/user): do not clobber it
        except gdb.error:
            pass
        try:
            gdb.execute(f"alias {short} = {full}", to_string=True)
        except gdb.error:
            pass
