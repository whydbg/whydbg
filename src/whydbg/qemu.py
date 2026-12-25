"""Run foreign-architecture Linux binaries under qemu-user, debugged via its gdbstub.

Used on arm64 hosts (Apple Silicon Docker) for x86-64 binaries, where ptrace
does not work under emulation. whydbg's re-run engine restarts the program
through QemuLauncher instead of GDB's `run`.
"""

from __future__ import annotations

import os
import platform
import shutil
import socket
import struct
import subprocess
import time
from typing import List, Optional

import gdb  # type: ignore

ELF_MACHINES = {62: "x86_64", 183: "aarch64", 3: "i386", 40: "arm", 243: "riscv64"}
HOST_MACHINE = {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "aarch64", "arm64": "aarch64"}


def elf_machine(path: str) -> Optional[str]:
    try:
        with open(path, "rb") as fh:
            head = fh.read(20)
    except OSError:
        return None
    if head[:4] != b"\x7fELF":
        return None
    return ELF_MACHINES.get(int.from_bytes(head[18:20], "little"))


def needs_qemu(path: str) -> bool:
    m = elf_machine(path)
    host = HOST_MACHINE.get(platform.machine())
    return m is not None and host is not None and m != host


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class QemuLauncher:
    def __init__(self, program: str, args: List[str], stdin: Optional[str] = None):
        self.program = os.path.abspath(program)
        self.args = list(args)
        self.stdin = stdin  # file fed to the program on every run (`run < file`)
        self.static = not _has_interp(self.program)
        self.alarms_disarmed = False
        machine = elf_machine(self.program)
        self.qemu = shutil.which(f"qemu-{machine}") or shutil.which(f"qemu-{machine}-static")
        if not self.qemu:
            raise gdb.GdbError(f"whydbg: qemu-{machine} not found (install qemu-user)")
        self.proc: Optional[subprocess.Popen] = None
        self.mute = False  # re-runs: hide the program's output
        self.loaded: dict = {}  # path -> load offset, added with add-symbol-file

    def start(self) -> None:
        """Start the program stopped at its entry point and connect GDB."""
        self.stop()
        port = _free_port()
        cmd = [self.qemu, "-g", str(port), self._runnable(), *self.args]
        if shutil.which("setarch"):  # same addresses every run
            cmd = ["setarch", platform.machine(), "-R", *cmd]
        quiet = subprocess.DEVNULL if self.mute else None
        feed = open(self.stdin, "rb") if self.stdin else None
        try:  # stderr is the program's too
            self.proc = subprocess.Popen(cmd, stdin=feed, stdout=quiet, stderr=quiet)
        finally:
            if feed:
                feed.close()
        deadline = time.time() + 10
        while True:
            try:
                gdb.execute(f"target remote 127.0.0.1:{port}", to_string=True)
                break
            except gdb.error:
                if time.time() > deadline or self.proc.poll() is not None:
                    raise gdb.GdbError("whydbg: could not connect to qemu's gdbstub")
                time.sleep(0.05)

        self._load_libraries()
        self._disarm_alarms()

    def _disarm_alarms(self) -> None:
        """qemu-user kills the program on SIGALRM without telling GDB, so
        `handle SIGALRM nopass` cannot help, and watched re-runs are slow
        enough to hit alarm() timeouts (common in CTF binaries). Turn every
        alarm(n) into alarm(0) instead: break on libc's alarm, or, in a static
        stripped binary, on its `mov $0x25,%eax; syscall` (x86-64 only)."""
        if self.alarms_disarmed or elf_machine(self.program) != "x86_64":
            return
        self.alarms_disarmed = True
        spots = []
        try:
            gdb.parse_and_eval("alarm")
            spots.append("alarm")
        except gdb.error:
            for addr in _syscall_sites(self.program, 0x25):
                spots.append(f"*{addr:#x}")
        for spec in spots:
            try:
                _AlarmDisarm(spec)
            except gdb.error:
                pass

    def _runnable(self) -> str:
        """qemu-user refuses files without the execute bit (a download, a file
        from a Mac mount): run a private executable copy then."""
        # os.access() says yes to root even without an x bit: read the mode
        if os.stat(self.program).st_mode & 0o111 and os.access(self.program, os.X_OK):
            return self.program
        if not getattr(self, "_copy", None):
            import tempfile
            fd, path = tempfile.mkstemp(prefix="whydbg-", suffix="-" + os.path.basename(self.program))
            with os.fdopen(fd, "wb") as out, open(self.program, "rb") as src:
                shutil.copyfileobj(src, out)
            os.chmod(path, 0o755)
            self._copy = path
        return self._copy

    def _load_libraries(self) -> None:
        """GDB does not see shared-library loads through qemu-user's gdbstub.

        Run to the program's entry point (the dynamic loader has mapped every
        library by then), walk the loader's link_map list and add each
        library's symbols at its load offset. Addresses repeat across runs, so
        this happens once."""
        if self.loaded or self.static:
            return
        entry = _auxv_entry()
        if entry is None:
            return
        if int(gdb.parse_and_eval("$pc")) & 0xFFFFFFFFFFFFFFFF == entry:
            self.static = True  # no dynamic loader: already at the entry, no libraries
            return
        gdb.execute(f"tbreak *{entry:#x}", to_string=True)
        gdb.execute("continue", to_string=True)
        for path, offset in _link_map(self.program, entry):
            if path in self.loaded or not os.path.exists(path):
                continue
            gdb.execute(f"add-symbol-file {path} -o {offset:#x}", to_string=True)
            self.loaded[path] = offset

    def __call__(self) -> None:
        """whydbg launcher protocol: start from the beginning and run until a stop."""
        from whydbg import gdb_plugin as gp
        with gp.quiet():
            self.start()
        gdb.execute("continue", to_string=True)

    def stop(self) -> None:
        if self.proc is None:
            return
        # Kill qemu first: asking it over the gdbstub makes it print
        # "Terminated via GDBstub" into the program's stderr.
        try:
            self.proc.kill()
            self.proc.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass
        self.proc = None
        try:
            if gdb.selected_inferior().pid:
                gdb.execute("kill", to_string=True)
        except gdb.error:
            pass


def _auxv_entry() -> Optional[int]:
    try:
        out = gdb.execute("info auxv", to_string=True)
    except gdb.error:
        return None
    for line in out.splitlines():
        if "AT_ENTRY" in line:
            return int(line.split()[-1], 16)
    return None


def _read_u64(addr: int) -> int:
    return int.from_bytes(gdb.selected_inferior().read_memory(addr, 8).tobytes(), "little")


def _read_cstr(addr: int, limit: int = 4096) -> str:
    out = b""
    while len(out) < limit:
        chunk = gdb.selected_inferior().read_memory(addr + len(out), 64).tobytes()
        if b"\0" in chunk:
            return (out + chunk.split(b"\0", 1)[0]).decode(errors="replace")
        out += chunk
    return out.decode(errors="replace")


def _dynamic_vaddr(path: str) -> Optional[tuple]:
    """(e_entry, PT_DYNAMIC p_vaddr) of a 64-bit little-endian ELF file."""
    import struct
    with open(path, "rb") as fh:
        ehdr = fh.read(64)
        if ehdr[4] != 2 or ehdr[5] != 1:
            return None
        e_entry, e_phoff = struct.unpack_from("<QQ", ehdr, 24)
        e_phentsize, e_phnum = struct.unpack_from("<HH", ehdr, 54)
        fh.seek(e_phoff)
        ph = fh.read(e_phentsize * e_phnum)
    for i in range(e_phnum):
        p_type = struct.unpack_from("<I", ph, i * e_phentsize)[0]
        if p_type == 2:  # PT_DYNAMIC
            p_vaddr = struct.unpack_from("<Q", ph, i * e_phentsize + 16)[0]
            return e_entry, p_vaddr
    return None


def _link_map(program: str, entry: int) -> List[tuple]:
    """(path, load offset) for every loaded shared object, from DT_DEBUG -> r_debug."""
    info = _dynamic_vaddr(program)
    if info is None:
        return []
    e_entry, dyn_vaddr = info
    dyn = (entry - e_entry) + dyn_vaddr  # load bias + vaddr (bias is 0 for non-PIE)
    r_debug = 0
    for i in range(512):
        tag, val = _read_u64(dyn + 16 * i), _read_u64(dyn + 16 * i + 8)
        if tag == 0:
            break
        if tag == 21:  # DT_DEBUG
            r_debug = val
    if not r_debug:
        return []
    out = []
    lm = _read_u64(r_debug + 8)  # r_map
    for _ in range(256):
        if not lm:
            break
        l_addr, l_name = _read_u64(lm), _read_u64(lm + 8)
        name = _read_cstr(l_name) if l_name else ""
        if name.startswith("/"):
            out.append((name, l_addr))
        lm = _read_u64(lm + 24)  # l_next
    return out


class _AlarmDisarm(gdb.Breakpoint):
    def __init__(self, spec: str):
        super().__init__(spec, internal=True)
        self.silent = True

    def stop(self) -> bool:
        gdb.execute("set $rdi = 0", to_string=True)
        return False


def _syscall_sites(path: str, nr: int) -> List[int]:
    """Addresses of `syscall` instructions preceded by `mov $nr,%eax` in the
    executable segments of an x86-64 ELF (non-PIE addresses)."""
    try:
        with open(path, "rb") as fh:
            data = fh.read()
        phoff = struct.unpack_from("<Q", data, 0x20)[0]
        phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
    except (OSError, struct.error):
        return []
    pattern = b"\xb8" + struct.pack("<I", nr) + b"\x0f\x05"
    out = []
    for k in range(phnum):
        p_type, p_flags, p_offset, p_vaddr, _, p_filesz = struct.unpack_from(
            "<IIQQQQ", data, phoff + k * phentsize)
        if p_type != 1 or not p_flags & 1:  # PT_LOAD, PF_X
            continue
        seg = data[p_offset:p_offset + p_filesz]
        at = seg.find(pattern)
        while at >= 0:
            out.append(p_vaddr + at + 5)
            at = seg.find(pattern, at + 1)
    return out


def _has_interp(path: str) -> bool:
    """True when the ELF asks for a dynamic loader (PT_INTERP)."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(1 << 16)
        phoff = struct.unpack_from("<Q", data, 0x20)[0]
        phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
        return any(struct.unpack_from("<I", data, phoff + k * phentsize)[0] == 3 for k in range(phnum))
    except (OSError, struct.error):
        return True


def setup(program: str, args: List[str], stdin: Optional[str] = None) -> QemuLauncher:
    """Load the program's symbols for a qemu session and install the launcher."""
    from whydbg import gdb_plugin as gp

    gdb.execute("set sysroot /", to_string=True)
    gdb.execute(f"file {program}", to_string=True)
    launcher = QemuLauncher(program, args, stdin)
    gp.LAUNCHER = launcher
    return launcher
