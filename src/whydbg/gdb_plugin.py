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
from typing import List, Optional

import gdb  # type: ignore

from whydbg import heap as heapmod
from whydbg.tracker import Frame, Tracker

TRACKER = Tracker()
# Last stop: signal name (SIGSEGV, ...) or None. Remote targets may not
# provide $_siginfo, so the stop event is the fallback.
LAST_SIGNAL: Optional[str] = None
CRASH_SIGNALS = {"SIGSEGV": 11, "SIGBUS": 7, "SIGABRT": 6, "SIGILL": 4, "SIGFPE": 8}
HINTS = True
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


SYSTEM_LIBS = ("libc.", "libc-", "ld-", "libstdc++", "libgcc", "libpthread", "whydbg_shim")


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
        out.append(Frame(f.pc(), f.name(), sal.symtab.filename if sal.symtab else None,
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


def _from_loader(frame: "gdb.Frame") -> bool:
    """ld.so has its own minimal malloc before libc is relocated; ignore it."""
    return os.path.basename(objfile_name(frame.pc()) or "").startswith("ld-")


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


def _reset_inflight(_event=None) -> None:
    _INFLIGHT.clear()


# ----------------------------------------------------------------- tracking

class _ReturnBP(gdb.FinishBreakpoint):
    def __init__(self, frame, kind: str, size: int, frames: List[Frame], old: int = 0):
        super().__init__(frame, internal=True)
        self.silent = True
        self.kind, self.size, self.frames, self.old = kind, size, frames, old
        self.thread = _thread_key()
        _INFLIGHT.setdefault(self.thread, []).append((self, _entry_key(frame)))

    def _done(self) -> None:
        calls = [c for c in _INFLIGHT.get(self.thread, []) if c[0] is not self]
        if calls:
            _INFLIGHT[self.thread] = calls
        else:
            _INFLIGHT.pop(self.thread, None)

    def stop(self):
        self._done()
        ret = _retval()
        if self.kind == "realloc":
            if self.old and ret:
                TRACKER.on_free(self.old, self.frames, kind="realloc")
            elif self.old and not self.size:  # realloc(p, 0) frees p
                TRACKER.on_free(self.old, self.frames)
                return False
        ev = TRACKER.on_alloc(self.kind, ret, self.size, self.frames)
        _probe(ev.seq)
        return STOP_AT_SEQ is not None and ev.seq == STOP_AT_SEQ

    def out_of_scope(self):
        self._done()


class _StopReturnBP(gdb.Breakpoint):
    """Return breakpoint for the one allocation the re-run must stop after.

    A FinishBreakpoint that stops makes GDB print "Program stopped."; an
    ordinary silent breakpoint at the return address does not."""

    def __init__(self, frame, kind: str, size: int, frames: List[Frame], old: int = 0):
        older = frame.older()
        super().__init__(f"*{older.pc():#x}", internal=True)
        self.silent = True
        self.kind, self.size, self.frames, self.old = kind, size, frames, old
        self.entry_sp = _sp(frame)
        self.thread = _thread_key()
        _INFLIGHT.setdefault(self.thread, []).append((self, _entry_key(frame)))

    def stop(self):
        if _thread_key() != self.thread or _sp(gdb.newest_frame()) < self.entry_sp:
            return False  # a deeper (recursive) call returning here
        _INFLIGHT[self.thread] = [c for c in _INFLIGHT.get(self.thread, []) if c[0] is not self]
        if not _INFLIGHT[self.thread]:
            _INFLIGHT.pop(self.thread, None)
        gdb.post_event(lambda: self.is_valid() and self.delete())
        return _ReturnBP.stop(self)

    def _done(self) -> None:
        pass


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
            ev = TRACKER.on_free(_arg(0), frames)
            _probe(ev.seq)
            return STOP_AT_SEQ is not None and ev.seq == STOP_AT_SEQ
        if self.kind == "malloc":
            size, old = _arg(0), 0
        elif self.kind == "calloc":
            size, old = _arg(0) * _arg(1), 0
        else:  # realloc
            old, size = _arg(0), _arg(1)
        if STOP_AT_SEQ is not None and TRACKER._next_seq() == STOP_AT_SEQ:
            _StopReturnBP(frame, self.kind, size, frames, old)
        else:
            _ReturnBP(frame, self.kind, size, frames, old)
        return False


_BREAKPOINTS: List[gdb.Breakpoint] = []


def _create_breakpoints() -> None:
    for spec, kind in (("malloc", "malloc"), ("calloc", "calloc"),
                       ("realloc", "realloc"), ("free", "free")):
        _BREAKPOINTS.append(_EntryBP(spec, kind))


def track_on() -> None:
    """Fast tracking through the LD_PRELOAD shim when it can be used (applies
    from the next run), else breakpoints on the allocator."""
    from whydbg import fasttrack
    if _BREAKPOINTS or fasttrack.ENABLED:
        return
    if fasttrack.enable():
        return
    track_slow()


def track_slow() -> None:
    """Breakpoint tracking: works on any target with malloc symbols, slowly."""
    if _BREAKPOINTS:
        return
    gdb.events.exited.connect(_reset_inflight)
    # Before `run`, libc is not loaded and GDB prints 'Function "calloc" not
    # defined.' for each pending breakpoint. Create them through a nested
    # `python` command so that noise is captured instead of printed.
    gdb.execute("python import whydbg.gdb_plugin as _w; _w._create_breakpoints()",
                to_string=True)


def tracking() -> bool:
    from whydbg import fasttrack
    return fasttrack.ENABLED or bool(_BREAKPOINTS)


def track_off() -> None:
    from whydbg import fasttrack
    fasttrack.disable()
    while _BREAKPOINTS:
        _BREAKPOINTS.pop().delete()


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


def can_restart() -> bool:
    return connection_type() in ("native", "")


def launch() -> None:
    """Re-run the program from the beginning until it stops; its output is
    hidden (the user saw it on the first run)."""
    from whydbg import fasttrack
    tty = gdb.parameter("inferior-tty") or ""
    gdb.execute("set inferior-tty /dev/null", to_string=True)
    if fasttrack.ENABLED:
        fasttrack.launch_env(STOP_AT_SEQ, bool(PROBES))
    try:
        gdb.execute("run", to_string=True)
    finally:
        gdb.execute(f"set inferior-tty {tty}" if tty else "set inferior-tty", to_string=True)
        if fasttrack.ENABLED:
            fasttrack.clear_launch_env()
            fasttrack.sync()


STOP_ID = 0  # bumps on every stop; a cached report is valid while it is unchanged
LAST_REPORT: Optional[tuple] = None  # (STOP_ID, explain report)


def _on_stop(event) -> None:
    global LAST_SIGNAL, STOP_ID
    STOP_ID += 1
    LAST_SIGNAL = event.stop_signal if isinstance(event, gdb.SignalEvent) else None
    try:
        from whydbg import fasttrack
        fasttrack.sync()
    except Exception:
        pass
    if _QUIET or not HINTS or LAST_SIGNAL not in CRASH_SIGNALS:
        return
    _print_hint()


def _print_hint() -> None:
    try:
        from whydbg import analysis
        print(analysis.crash_hint())
    except Exception as e:  # never break the user's session over a hint
        print(f"whydbg: {e}")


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


def _heap_range() -> Optional[tuple]:
    inf = gdb.selected_inferior()
    if inf.pid and connection_type() == "native":
        try:
            with open(f"/proc/{inf.pid}/maps") as fh:
                for line in fh:
                    if line.rstrip().endswith("[heap]"):
                        lo, hi = line.split()[0].split("-")
                        return int(lo, 16), int(hi, 16)
        except OSError:
            pass
    # Core dumps and remote targets: ask glibc where the heap is.
    try:
        base = int(gdb.parse_and_eval("mp_.sbrk_base"))
        top = int(gdb.parse_and_eval("main_arena.top"))
        if base and top:
            top_size = heapmod.u64(_read(top + 8, 8)) & ~heapmod.SIZE_BITS
            return base, top + top_size
    except (gdb.error, gdb.MemoryError):
        pass
    return None


def _arena() -> Optional[heapmod.ArenaInfo]:
    """Read main_arena via libc debug symbols. None when symbols are missing."""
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


def current_heap() -> heapmod.Heap:
    rng = _heap_range()
    if rng is None:
        raise gdb.GdbError("whydbg: no [heap] mapping (process not running, or no malloc yet)")
    return heapmod.parse_heap(_read, rng[0], rng[1], _arena())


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
          f"arena={'main_arena' if h.arena_parsed else 'unavailable (install libc debug symbols)'}")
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
    """whydbg: ask your debugger why. Subcommands: track, heap, chunk, events."""

    def __init__(self):
        super().__init__("why", gdb.COMMAND_USER, prefix=True)


class WhyTrack(gdb.Command):
    """why track [on|off|clear]: record heap calls with their call sites."""

    def __init__(self):
        super().__init__("why track", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        arg = arg.strip() or "on"
        if arg == "on":
            track_on()
            from whydbg import fasttrack
            how = " (fast, from the next run)" if fasttrack.ENABLED else ""
            print(f"whydbg: tracking malloc/calloc/realloc/free{how}")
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
        cmd_chunk(expr, as_json)


class WhyEvents(gdb.Command):
    """why events [N]: show the last N heap events (default 20)."""

    def __init__(self):
        super().__init__("why events", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        cmd_events(int(arg) if arg.strip() else 20)


def _split_flags(arg: str):
    words = gdb.string_to_argv(arg)
    flags = {w for w in words if w.startswith("--")}
    rest = [w for w in words if not w.startswith("--")]
    return flags, rest


def _hexify(o):
    """JSON for agents: keep ints, but it is easier to read addresses as hex strings."""
    return json.dumps(o, default=str)


class WhyExplain(gdb.Command):
    """why explain [--json] [--no-rerun]: explain why the program crashed.

    Finds the bad value and corrupted heap metadata, then re-runs the program
    with watchpoints to find who wrote them (needs `why track on` from the start)."""

    def __init__(self):
        super().__init__("why explain", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        from whydbg import analysis
        flags, _ = _split_flags(arg)
        r = analysis.explain_crash(rerun="--no-rerun" not in flags)
        print(_hexify(r) if "--json" in flags else analysis.format_report(r))


class WhyWhoWrote(gdb.Command):
    """why who-wrote <expr> [--json]: re-run and list every write to an address."""

    def __init__(self):
        super().__init__("why who-wrote", gdb.COMMAND_USER, gdb.COMPLETE_EXPRESSION)

    def invoke(self, arg, from_tty):
        from whydbg import analysis
        flags, rest = _split_flags(arg)
        if not rest:
            raise gdb.GdbError("usage: why who-wrote <expr> [--json]")
        addr = int(gdb.parse_and_eval(" ".join(rest))) & 0xFFFFFFFFFFFFFFFF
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
                depth = int(f.split("=", 1)[1])
        if not rest:
            raise gdb.GdbError("usage: why graph <expr> [--json] [--depth=N]")
        g = analysis.object_graph(" ".join(rest), depth=depth)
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
    """why report [path] [--no-rerun]: write an HTML memory map + timeline (default whydbg-report.html)."""

    def __init__(self):
        super().__init__("why report", gdb.COMMAND_USER, gdb.COMPLETE_FILENAME)

    def invoke(self, arg, from_tty):
        from whydbg import analysis
        flags, rest = _split_flags(arg)
        path = analysis.write_report(rest[0] if rest else "whydbg-report.html",
                                     rerun="--no-rerun" not in flags)
        print(f"whydbg: report written to {path}")


class WhyTui(gdb.Command):
    """why tui [--no-rerun]: full-screen terminal view of the crash.

    Cause chain, heap map over time, events and details. Arrow keys move
    through time, n/p jump between cause-chain steps, q returns to GDB."""

    def __init__(self):
        super().__init__("why tui", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        from whydbg import analysis, tui
        flags, _ = _split_flags(arg)
        data = analysis.report_data(rerun="--no-rerun" not in flags)
        tui.show(data)


def _plain_args(argstr: str) -> List[str]:
    """Program arguments from a `run`-style string, without shell redirections."""
    import shlex
    out, skip = [], False
    for tok in shlex.split(argstr or ""):
        if skip:
            skip = False
            continue
        if tok in ("<", ">", "2>", ">>", "2>&1"):
            skip = tok != "2>&1"
            continue
        if tok.startswith(("<", ">", "2>")):
            continue
        out.append(tok)
    return out


def start_program(arg: str = "", from_tty: bool = False, capture: bool = False) -> None:
    """First run of the program (output to the terminal)."""
    gdb.execute(f"run {arg}" if arg.strip() else "run", from_tty, to_string=capture)


class WhyRun(gdb.Command):
    """why run [args]: same as `run` (kept for scripts that used it)."""

    def __init__(self):
        super().__init__("why run", gdb.COMMAND_RUNNING, gdb.COMPLETE_FILENAME)

    def invoke(self, arg, from_tty):
        start_program(arg, from_tty)


def _prompt(_current) -> str:
    # \001/\002 tell readline the escapes take no room
    return "\001\033[1;36m\002whydbg❯\001\033[0m\002 "


class WhyAuto(gdb.Command):
    """why auto [program [args]]: run, explain the crash, then offer the next step.

    What the `whydbg` launcher runs. The program's output shows live; GDB's own
    messages are hidden."""

    def __init__(self):
        super().__init__("why auto", gdb.COMMAND_RUNNING, gdb.COMPLETE_FILENAME)

    def invoke(self, arg, from_tty):
        import json
        import shlex
        from whydbg import __version__, analysis
        argv = shlex.split(arg) if arg.strip() else json.loads(os.environ.get("WHYDBG_ARGV", "[]"))
        if argv:
            gdb.execute(f"file {shlex.quote(argv[0])}", to_string=True)
            redir = ("<", ">", ">>", "2>", "2>&1")
            gdb.execute("set args " + " ".join(a if a in redir else shlex.quote(a) for a in argv[1:]),
                        to_string=True)
        program = gdb.current_progspace().filename
        if not program:
            raise gdb.GdbError("usage: why auto <program> [args]")
        gdb.prompt_hook = _prompt
        name = os.path.basename(program)
        shown = [a for k, a in enumerate(argv[1:]) if a not in ("<",) and (k == 0 or argv[k] != "<")]
        print(f"\n {BOLD}{CYAN}whydbg{RESET} {DIM}{__version__}{RESET}  {BOLD}{name}{RESET}"
              f" {DIM}{' '.join(shown)}{RESET}")
        print(f" {DIM}{'─' * 3} program output {'─' * 40}{RESET}")
        import sys as _sys
        _sys.stdout.flush()  # before the program writes to the same terminal
        cps = _mute(True)
        global _QUIET
        _QUIET += 1  # no crash hint: the full explanation follows
        try:
            start_program(capture=True)
        except gdb.error as e:
            print(f" {RED}✖ could not start {name}: {e}{RESET}")
            return
        finally:
            _QUIET -= 1
            _unmute(cps)
        print(f" {DIM}{'─' * 59}{RESET}")
        if not analysis.signal_info():
            code = _exit_code()
            if code is None:
                print(f" {YELLOW}■ {name} stopped (not a crash){RESET}")
            elif code == 0:
                print(f" {GREEN}✔ {name} exited normally{RESET}  {DIM}no crash to explain{RESET}")
            else:
                print(f" {YELLOW}■ {name} exited with code {code}{RESET}  {DIM}no crash to explain{RESET}")
            _menu(crashed=False)
            return
        r = analysis.explain_crash(True)
        print(analysis.format_report(r, footer=False))
        _menu(crashed=True)


def _exit_code() -> Optional[int]:
    try:
        v = gdb.parse_and_eval("$_exitcode")
        return None if v.type.code == gdb.TYPE_CODE_VOID else int(v)
    except gdb.error:
        return None


def _read_key(prompt: str) -> str:
    """One keypress (no Enter needed) on a terminal; a line otherwise."""
    import sys
    import termios
    import tty
    sys.stdout.write(prompt)
    sys.stdout.flush()
    try:
        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
    except (termios.error, ValueError, OSError):
        try:
            return input().strip().lower()
        except (EOFError, KeyboardInterrupt):
            return "q"
    try:
        tty.setcbreak(fd)
        ch = os.read(fd, 1).decode("utf-8", "replace")
    except KeyboardInterrupt:
        ch = "q"
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
    if ch in ("\x03", "\x04", ""):  # Ctrl-C, Ctrl-D, EOF
        ch = "q"
    print(ch if ch.isprintable() else "")
    return ch.strip().lower()


def _menu(crashed: bool) -> None:
    keys = ([("t", "browse it (TUI)"), ("r", "save HTML report")] if crashed else []) + \
           [("g", "GDB prompt"), ("q", "quit")]
    line = "   ".join(f"{BOLD}{CYAN}{k}{RESET} {v}" for k, v in keys)
    while True:
        print(f"\n   {line}")
        choice = _read_key(f"{BOLD}{CYAN}   ❯ {RESET}")
        if choice in ("q", "quit", "exit"):
            gdb.execute("set confirm off", to_string=True)
            if analysis_live():
                gdb.execute("kill", to_string=True)
            gdb.execute("quit")
        if not choice:
            continue
        if choice == "g":
            print(f"   {DIM}GDB commands work here; `help why` lists whydbg's. `q` quits.{RESET}")
            return
        if crashed and choice == "t":
            gdb.execute("why tui")
        elif crashed and choice == "r":
            from whydbg import analysis
            name = os.path.basename(gdb.current_progspace().filename or "program")
            path = analysis.write_report(f"whydbg-{name}.html")
            print(f"   {GREEN}✔{RESET} saved {path}  {DIM}(open it in a browser){RESET}")


def analysis_live() -> bool:
    try:
        return is_live()
    except Exception:
        return False


class WhyHints(gdb.Command):
    """why hints [on|off]: print a one-line verdict when the program crashes."""

    def __init__(self):
        super().__init__("why hints", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        global HINTS
        HINTS = arg.strip() != "off"
        print(f"whydbg: crash hints {'on' if HINTS else 'off'}")


def register() -> None:
    gdb.events.stop.connect(_on_stop)
    WhyCommand()
    WhyTrack()
    WhyHeap()
    WhyChunk()
    WhyEvents()
    WhyExplain()
    WhyWhoWrote()
    WhySummary()
    WhyGraph()
    WhyReport()
    WhyTui()
    WhyHints()
    WhyRun()
    WhyAuto()
    try:  # `whydbg explain` works too
        gdb.execute("alias whydbg = why", to_string=True)
    except gdb.error:
        pass
