"""Fast heap tracking: an LD_PRELOAD shim logs every allocator call in the
program's own memory, and GDB reads the log whenever the program stops.

The breakpoint tracker stops the program twice per malloc (entry and return),
some milliseconds each: a program with 50,000 allocations takes minutes. The
shim costs microseconds per call. It needs a dynamically linked program, a C
compiler to build the shim once, and a native target; otherwise whydbg falls
back to breakpoints.
"""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import struct
import subprocess
from typing import Dict, List, Optional, Tuple

import gdb  # type: ignore

from whydbg import gdb_plugin as gp
from whydbg.tracker import Frame

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "shim", "whydbg_shim.c")
NPC = 12
EV = struct.Struct(f"<{4 + NPC}Q")
KINDS = {1: "malloc", 2: "calloc", 3: "realloc"}

ENABLED = False          # tracking goes through the shim
_path: Optional[str] = None
_saved_preload: Optional[str] = None
_state = {"pid": None, "cursor": 0, "syms": None, "warned": False}
_pc_cache: Dict[int, tuple] = {}
_frames_cache: Dict[tuple, List[Frame]] = {}


def build() -> Optional[str]:
    """Compile the shim once per source version and machine; None without a compiler."""
    try:
        with open(SRC, "rb") as fh:
            src = fh.read()
    except OSError:
        return None
    tag = hashlib.sha1(src + platform.machine().encode()).hexdigest()[:12]
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    out = os.path.join(base, "whydbg", f"whydbg_shim-{tag}.so")
    if os.path.exists(out):
        return out
    cc = os.environ.get("CC") or shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        return None
    os.makedirs(os.path.dirname(out), exist_ok=True)
    tmp = f"{out}.{os.getpid()}"
    try:
        r = subprocess.run([cc, "-shared", "-fPIC", "-O2", "-o", tmp, SRC],
                           capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    os.replace(tmp, out)
    return out


def _dynamic(path: str) -> bool:
    """Has the ELF file a PT_INTERP header, i.e. does ld.so load it (and LD_PRELOAD)?"""
    try:
        with open(path, "rb") as fh:
            hdr = fh.read(64)
            if hdr[:4] != b"\x7fELF" or hdr[4] != 2:  # 64-bit only
                return False
            phoff, = struct.unpack_from("<Q", hdr, 32)
            phentsize, phnum = struct.unpack_from("<HH", hdr, 54)
            fh.seek(phoff)
            ph = fh.read(phentsize * phnum)
    except OSError:
        return False
    return any(struct.unpack_from("<I", ph, i * phentsize)[0] == 3 for i in range(phnum))


def _env(name: str) -> Optional[str]:
    out = gdb.execute(f"show environment {name}", to_string=True).strip()
    if "not defined" in out or not out.startswith(name):
        return None
    return out.split("=", 1)[1].strip() if "=" in out else ""


def _setenv(name: str, value: Optional[str]) -> None:
    if value is None:
        gdb.execute(f"unset environment {name}", to_string=True)
    else:
        gdb.execute(f"set environment {name}={value}", to_string=True)


def enable() -> bool:
    """Preload the shim into the next run. False when it cannot be used."""
    global ENABLED, _path, _saved_preload
    if ENABLED:
        return True
    if os.environ.get("WHYDBG_SLOW_TRACKING") or not gp.can_restart():
        return False
    prog = gdb.current_progspace().filename
    if not prog or not _dynamic(prog):
        return False
    _path = build()
    if not _path:
        return False
    _saved_preload = _env("LD_PRELOAD")
    _setenv("LD_PRELOAD", _path + (":" + _saved_preload if _saved_preload else ""))
    _EventBP.create()
    gdb.events.exited.connect(_on_exit)
    ENABLED = True
    return True


def disable() -> None:
    global ENABLED
    if not ENABLED:
        return
    _setenv("LD_PRELOAD", _saved_preload)
    _EventBP.remove()
    try:
        gdb.events.exited.disconnect(_on_exit)
    except Exception:
        pass
    ENABLED = False


def _on_exit(_event=None) -> None:
    _state.update(pid=None, cursor=0, syms=None)


def launch_env(stop_seq: Optional[int], every: bool) -> None:
    """Environment for the next run: where the shim must call whydbg_event."""
    _setenv("WHYDBG_STOP_SEQ", str(stop_seq) if stop_seq else None)
    _setenv("WHYDBG_EVERY", "1" if every else None)


def clear_launch_env() -> None:
    launch_env(None, False)


def _symbols() -> Optional[dict]:
    pid = gdb.selected_inferior().pid
    if _state["pid"] == pid and _state["syms"]:
        return _state["syms"]
    try:
        syms = {name: int(gdb.parse_and_eval(f"(unsigned long)&{name}"))
                for name in ("whydbg_log", "whydbg_n", "whydbg_cap", "whydbg_stop_seq",
                             "whydbg_every")}
    except gdb.error:
        return None
    if _state["pid"] != pid:
        gp.TRACKER.clear()
        _state.update(pid=pid, cursor=0)
    _state["syms"] = syms
    return syms


def active() -> bool:
    """Is the shim loaded in the running program (not dropped by a setuid exec)?"""
    return ENABLED and gp.is_live() and _symbols() is not None


def _u64(addr: int) -> int:
    return struct.unpack("<Q", gp._read(addr, 8))[0]


def arm(stop_seq: Optional[int], every: bool = False) -> None:
    """Change where the running program's shim calls whydbg_event."""
    syms = _symbols()
    if not syms:
        return
    inf = gdb.selected_inferior()
    inf.write_memory(syms["whydbg_stop_seq"], struct.pack("<Q", stop_seq or 0))
    inf.write_memory(syms["whydbg_every"], struct.pack("<Q", 1 if every else 0))


def sync() -> int:
    """Feed log entries written since the last sync into the tracker."""
    if not ENABLED or not gp.is_live():
        return 0
    syms = _symbols()
    if syms is None:
        return 0
    try:
        n, cap, log = _u64(syms["whydbg_n"]), _u64(syms["whydbg_cap"]), _u64(syms["whydbg_log"])
    except Exception:
        return 0
    if n < _state["cursor"]:  # a new run in the same pid
        gp.TRACKER.clear()
        _state["cursor"] = 0
    end = min(n, cap)
    start = _state["cursor"]
    if end <= start or not log:
        return 0
    if n > cap and not _state["warned"]:
        _state["warned"] = True
        gp.note(f"heap log full after {cap:,} events: later ones are not tracked")
    data = gp._read(log + start * EV.size, (end - start) * EV.size)
    done = 0
    for vals in EV.iter_unpack(data):
        kind, addr, size, npc = vals[:4]
        if kind == 0:
            break  # a thread is still writing this slot
        frames = _frames(vals[4:4 + min(npc, NPC)])
        if kind in KINDS:
            gp.TRACKER.on_alloc(KINDS[kind], addr, size, frames)
        elif kind == 4:
            gp.TRACKER.on_free(addr, frames)
        else:
            gp.TRACKER.on_free(addr, frames, kind="realloc")
        done += 1
    _state["cursor"] = start + done
    return done


def _pc_info(pc: int) -> tuple:
    """(name, file, line, system, shim) for a return address, cached."""
    hit = _pc_cache.get(pc)
    if hit is not None:
        return hit
    so = gp.objfile_name(pc) or ""
    base = os.path.basename(so)
    shim = base.startswith("whydbg_shim")
    name = file = line = None
    try:
        block = gdb.block_for_pc(pc - 1)
        while block is not None and block.function is None:
            block = block.superblock
        if block is not None:
            name = block.function.name
    except RuntimeError:
        pass
    sal = gdb.find_pc_line(pc - 1)
    if sal.symtab:
        file, line = sal.symtab.filename, sal.line
    system = base.startswith(gp.SYSTEM_LIBS) or bool(file and file.startswith(("/usr/include", "/usr/lib")))
    if name is None and not system and not shim:
        try:
            out = gdb.execute(f"info symbol {pc - 1:#x}", to_string=True)
            if not out.startswith("No symbol"):
                name = out.split()[0]
        except gdb.error:
            pass
    info = (name, file, line, system, shim)
    _pc_cache[pc] = info
    return info


class _Named:
    """Just enough of a gdb.Frame for gp._is_wrapper."""

    def __init__(self, name):
        self._name = name

    def name(self):
        return self._name


def _frames(pcs: Tuple[int, ...]) -> List[Frame]:
    hit = _frames_cache.get(pcs)
    if hit is not None:
        return hit
    infos = [(pc,) + _pc_info(pc) for pc in pcs]
    infos = [i for i in infos if not i[5]]  # drop the shim's own frames
    k = 0
    while k < len(infos) - 1 and ((infos[k][1] or "") in gp.ALLOC_FUNCS or infos[k][4]):
        k += 1
    while k < len(infos) - 1 and gp._is_wrapper(_Named(infos[k][1])):
        k += 1
    out = [Frame(pc, name, file, line) for pc, name, file, line, _s, _h in infos[k:k + gp.MAX_FRAMES]]
    _frames_cache[pcs] = out
    return out


class _EventBP(gdb.Breakpoint):
    """Breaks in whydbg_event(seq): the re-run's stop point, and the per-event
    probe when the stepped re-run reads watched words at every heap event."""

    _bp: Optional["_EventBP"] = None

    @classmethod
    def create(cls) -> None:
        if cls._bp is None or not cls._bp.is_valid():
            gdb.execute("python import whydbg.fasttrack as _f; _f._EventBP._bp = _f._EventBP('whydbg_event')",
                        to_string=True)

    @classmethod
    def remove(cls) -> None:
        if cls._bp is not None and cls._bp.is_valid():
            cls._bp.delete()
        cls._bp = None

    def __init__(self, spec: str):
        super().__init__(spec, internal=True)
        self.silent = True

    def stop(self):
        seq = gp._arg(0)
        sync()
        gp._probe(seq)
        return gp.STOP_AT_SEQ is not None and seq == gp.STOP_AT_SEQ
