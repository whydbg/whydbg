"""MCP server: high-level crash analysis tools for AI agents.

Instead of raw GDB commands, agents get answers:
  debug_start     run a program under GDB + whydbg until it crashes
  explain_crash   cause chain: allocation, free, bad write, crash
  who_wrote       every write to an address, with source lines
  heap_summary    heap state, live allocation sites, corruption
  object_graph    objects reachable from a variable, with dangling pointers marked
  gdb_command     escape hatch for anything else

Run: whydbg-mcp  (needs gdb on PATH, Linux, glibc)
"""

from __future__ import annotations

import atexit
from typing import List, Optional

try:  # mcp >= 2
    from mcp.server.mcpserver import MCPServer as _Server
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as _Server

from whydbg import __version__
from whydbg.jsonfmt import hex_addrs as _addrs_to_hex
from whydbg.session import GdbError, GdbSession

mcp = _Server("whydbg", instructions=(
    "Crash root-cause analysis for C/C++ programs on Linux. Call debug_start, "
    "then explain_crash. Use who_wrote, object_graph and heap_summary to dig deeper."))
_session: Optional[GdbSession] = None


def _require() -> GdbSession:
    if _session is None:
        raise GdbError("no program loaded: call debug_start first")
    return _session


@mcp.tool()
def debug_start(program: str, args: Optional[List[str]] = None,
                stdin_file: Optional[str] = None) -> dict:
    """Run a Linux program under GDB with heap tracking until it crashes or exits.

    Call this first. Build the program with -g for source lines.
    Returns how it stopped and the program's own output."""
    global _session
    if _session is not None:
        _session.close()
    _session = GdbSession()
    stop = _session.start(program, args, stdin_file)
    return {"stop": stop, "program_output": _session.output()}


@mcp.tool()
def explain_crash(rerun: bool = True) -> dict:
    """Explain why the program crashed.

    Returns a verdict (use-after-free, heap-overflow, double-free, null-deref,
    unknown), a plain-language explanation and the cause chain in time order:
    allocations, frees, the write that planted the bad value, and the crash.
    With rerun=true the program is re-executed with watchpoints to find who
    wrote the corrupted memory (deterministic programs only)."""
    flag = "" if rerun else " --no-rerun"
    r = _require().execute_json(f"why explain --json{flag}", timeout=600)
    return _addrs_to_hex({k: r[k] for k in (
        "verdict", "chain", "signal", "crash_site", "crash_line", "abort_message",
        "pointers", "bad_values", "heap_issues", "anomalies", "backtrace") if k in r})


@mcp.tool()
def who_wrote(address: str) -> dict:
    """List every write to a heap address since it was allocated, with source lines.

    address: a C expression, e.g. "0x5555555592b0", "&u->greet", "p + 8".
    Re-executes the program with a hardware watchpoint."""
    return _addrs_to_hex(_require().execute_json(f"why who-wrote {address} --json", timeout=600))


@mcp.tool()
def heap_summary() -> dict:
    """Summarize the glibc heap: chunk states, free bins, biggest live
    allocation sites, detected corruption and allocator misuse."""
    return _addrs_to_hex(_require().execute_json("why summary --json"))


@mcp.tool()
def object_graph(expression: str, depth: int = 3) -> dict:
    """Objects reachable from a variable or pointer expression in the selected frame.

    Each node carries its heap status: live, dangling (freed), reused
    (freed then reallocated), null or invalid. Code pointers that do not point
    into code are marked valid=false."""
    return _addrs_to_hex(
        _require().execute_json(f"why graph {expression} --json --depth={int(depth)}"))


@mcp.tool()
def save_report(path: str = "whydbg-report.html") -> dict:
    """Write a self-contained HTML report (memory map, timeline scrubber, cause
    chain) that a person can open in a browser. Returns the file path."""
    out = _require().execute(f"why report {path}", timeout=600)
    return {"path": path, "log": out.strip().splitlines()[-1:] }


@mcp.tool()
def triage_crashes(program: str, crashes: List[str], args: Optional[List[str]] = None,
                   stdin: bool = False, timeout: int = 120) -> dict:
    """Group many crashing inputs (a fuzzer's crashes/ directory, or files) by root
    cause and rate each group's exploitability. `args` is the program's argument
    list with "@@" where the input file goes (default ["@@"]); set stdin=True to
    feed inputs on stdin. Each group gives the root cause, a verdict, the input
    bytes found in the program counter or corrupted memory, and the inputs."""
    from whydbg import triage
    files = triage.collect(crashes)
    if not files:
        return {"error": "no input files found"}
    target = args if args is not None else ([] if stdin else ["@@"])
    groups, failed = triage.triage(program, files, target, stdin=stdin, timeout=timeout)
    return {"inputs": len(files), "groups": [g.to_dict() for g in groups],
            "failed": [{"input": c, "error": e} for c, e in failed]}


@mcp.tool()
def gdb_command(command: str) -> str:
    """Run any GDB command and return its text output (e.g. "bt", "frame 1", "p *u")."""
    return _require().execute(command)


@atexit.register
def _cleanup() -> None:
    if _session is not None:
        _session.close()


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
