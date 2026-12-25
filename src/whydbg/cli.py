"""whydbg command line.

    whydbg prog.c [args...]          build with debug info, run, explain the crash
    whydbg ./prog [args...]          run a binary under GDB, explain the crash
    whydbg ./prog < input            (stdin is passed through)
    whydbg core ./prog core          explain a core dump
    whydbg triage ./prog crashes/    group a fuzzer's crashes by root cause
    whydbg gdbinit                   print the line that loads whydbg in your own GDB
    whydbg mcp                       MCP server for AI agents (needs `whydbg[mcp]`)

Linux only: whydbg drives your system GDB with ptrace and hardware watchpoints.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from typing import List, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
GDBINIT = os.path.join(HERE, "gdbinit.py")
SOURCES = (".c", ".cc", ".cpp", ".cxx")


def _gdb() -> str:
    gdb = os.environ.get("WHYDBG_GDB") or shutil.which("gdb")
    if not gdb:
        sys.exit("whydbg: gdb not found. Install it (apt install gdb libc6-dbg, dnf install gdb).")
    return gdb


def _check_platform() -> None:
    if sys.platform != "linux":
        sys.exit("whydbg: Linux only (it debugs with ptrace and hardware watchpoints).\n"
                 "On macOS, run it on a Linux machine or VM of the binary's architecture.")


def build(src: str) -> str:
    """Compile one source file with debug info; return the binary's path.

    The compiler's output is shown only when the build fails."""
    out_dir = os.path.join(os.path.dirname(os.path.abspath(src)) or ".", ".whydbg-build")
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, os.path.splitext(os.path.basename(src))[0])
    cc = os.environ.get("CC", "gcc") if src.endswith(".c") else os.environ.get("CXX", "g++")
    cmd = [cc, "-g", "-O0", "-fno-omit-frame-pointer", "-o", out, src, "-lpthread"]
    cmd += shlex.split(os.environ.get("WHYDBG_CFLAGS", ""))
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode:
        sys.stderr.write(proc.stdout + proc.stderr)
        sys.exit(f"whydbg: build failed: {' '.join(cmd)}")
    return out


def run(target: str, args: List[str]) -> int:
    """Run a program under GDB with whydbg: explain the crash, then a menu."""
    if target.endswith(SOURCES):
        target = build(target)
    if not os.path.exists(target):
        sys.exit(f"whydbg: {target}: no such file")
    argline = " ".join(shlex.quote(a) for a in [target, *args])
    stdin_file = None
    if not sys.stdin.isatty():
        # `whydbg ./prog < input`: GDB needs the terminal for the menu, so hand
        # the program a copy of stdin through a file redirection.
        fd, stdin_file = tempfile.mkstemp(prefix="whydbg-stdin-")
        with os.fdopen(fd, "wb") as fh:
            shutil.copyfileobj(sys.stdin.buffer, fh)
        argline += f" < {shlex.quote(stdin_file)}"
    cmd = [_gdb(), "-q", "-nx", "-ex", "set debuginfod enabled off", "-ex", "set pagination off",
           "-x", GDBINIT,
           "-ex", f"why auto {argline}"]
    env = dict(os.environ, WHYDBG_AUTO="1")
    try:
        if stdin_file:
            with open("/dev/tty", "rb") as tty:
                return subprocess.call(cmd, env=env, stdin=tty)
        return subprocess.call(cmd, env=env)
    except OSError:  # no terminal (CI, pipes): explain, then the menu reads EOF and quits
        return subprocess.call(cmd, env=env, stdin=subprocess.DEVNULL)
    finally:
        if stdin_file:
            os.unlink(stdin_file)


def core(program: str, corefile: str) -> int:
    return subprocess.call([_gdb(), "-q", "-nx", "-ex", "set pagination off", "-x", GDBINIT,
                            "-ex", "why explain",
                            program, corefile], env=dict(os.environ, WHYDBG_AUTO="1"))


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__.strip())
        return 0
    if argv[0] in ("-V", "--version"):
        from whydbg import __version__
        print(f"whydbg {__version__}")
        return 0
    cmd = argv[0]
    if cmd == "gdbinit":
        print(f"source {GDBINIT}")
        print(f"# add it to ~/.gdbinit:  whydbg gdbinit >> ~/.gdbinit", file=sys.stderr)
        return 0
    _check_platform()
    if cmd == "triage":
        from whydbg import triage
        rest = argv[1:]
        if rest and rest[0].endswith(SOURCES):
            rest[0] = build(rest[0])
        return triage.main(rest)
    if cmd == "mcp":
        from whydbg import mcp_server
        mcp_server.main()
        return 0
    if cmd == "core":
        if len(argv) != 3:
            sys.exit("usage: whydbg core ./prog core")
        return core(argv[1], argv[2])
    if cmd == "run":
        argv = argv[1:]
    return run(argv[0], argv[1:])


if __name__ == "__main__":
    sys.exit(main())
