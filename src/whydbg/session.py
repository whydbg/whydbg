"""Drive a GDB process with whydbg loaded, for the MCP server and scripts.

Runs plain GDB CLI over pipes. After each command it prints a unique
marker, and output is read up to that marker.
"""

from __future__ import annotations

import itertools
import json
import os
import queue
import shlex
import subprocess
import tempfile
import threading
from typing import List, Optional

GDBINIT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gdbinit.py")


class GdbError(RuntimeError):
    pass


class GdbSession:
    def __init__(self, gdb: str = "gdb", timeout: float = 120.0):
        self.timeout = timeout
        self._ids = itertools.count(1)
        self.tmp = tempfile.mkdtemp(prefix="whydbg-")
        self.program_output = os.path.join(self.tmp, "program.out")
        self.proc = subprocess.Popen(
            [gdb, "-q", "-nx", "-x", GDBINIT],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1,
        )
        self._lines: "queue.Queue[Optional[str]]" = queue.Queue()
        threading.Thread(target=self._pump, daemon=True).start()
        for cmd in ("set pagination off", "set confirm off", "set width 0",
                    "set debuginfod enabled off", "set style enabled off"):
            self.execute(cmd)

    def _pump(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self._lines.put(line)
        self._lines.put(None)

    def execute(self, command: str, timeout: Optional[float] = None) -> str:
        if self.proc.poll() is not None:
            raise GdbError("gdb has exited")
        marker = f"@@whydbg-done-{next(self._ids)}@@"
        assert self.proc.stdin is not None
        self.proc.stdin.write(f"{command}\necho \\n{marker}\\n\n")
        self.proc.stdin.flush()
        out: List[str] = []
        while True:
            try:
                line = self._lines.get(timeout=timeout or self.timeout)
            except queue.Empty:
                raise GdbError(f"timeout waiting for: {command}")
            if line is None:
                raise GdbError("gdb exited:\n" + "".join(out))
            if line.strip() == marker:
                break
            out.append(line)
        return "".join(out).replace("(gdb) ", "").strip("\n")

    def execute_json(self, command: str, timeout: Optional[float] = None) -> dict:
        out = self.execute(command, timeout)
        for line in reversed(out.splitlines()):
            line = line.strip()
            if line.startswith("{"):
                return json.loads(line)
        raise GdbError(out.strip() or f"no output from: {command}")

    def start(self, program: str, args: Optional[List[str]] = None,
              stdin: Optional[str] = None) -> str:
        """Load a program, turn on tracking and run it until it stops or exits."""
        self.execute(f"file {shlex.quote(program)}")
        self.execute("why track on")
        redir = f" < {shlex.quote(stdin or '/dev/null')} > {shlex.quote(self.program_output)} 2>&1"
        self.execute("set args " + " ".join(shlex.quote(a) for a in (args or [])) + redir)
        return self.execute("why run")

    def output(self, limit: int = 4000) -> str:
        try:
            with open(self.program_output, errors="replace") as fh:
                data = fh.read()
        except OSError:
            return ""
        return data[-limit:]

    def close(self) -> None:
        if self.proc.poll() is None:
            try:
                self.execute("kill", timeout=5)
            except GdbError:
                pass
            self.proc.terminate()
