"""`why ask`: Claude Code or Codex inside GDB, with the crash in front of them.

The agent runs as a child process (`claude -p` or `codex exec`) in GDB's
working directory, so it can read the sources. It gets whydbg's report, and
it can run GDB commands in this live session through a small `gdb-cmd`
script: the script drops a request file in a private directory, and GDB,
which waits for the agent in its own main thread, runs the command and
writes the answer back. No sockets, no threads inside GDB.

By default the agent only looks: inspection commands are allowed, and GDB's
observer settings refuse memory and register writes and inferior calls for
the duration of each command. `why ask --write` also lets it run, step,
set breakpoints and change memory. Shell and Python commands are never
passed through.
"""

from __future__ import annotations

import atexit
import json
import os
import re
import select
import shutil
import subprocess
import tempfile
import time
from typing import Dict, List, Optional, Tuple

import gdb  # type: ignore

from whydbg import gdb_plugin as gp

AGENTS = ("claude", "codex")
SESSIONS: Dict[str, str] = {}  # agent -> session id, for follow-up questions
LAST_AGENT: Optional[str] = None
MAX_OUTPUT = 16000
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x01|\x02")

# First words of commands that only read. pwndbg's and GEF's are included.
READ_ONLY = {
    "x", "p", "print", "output", "inspect", "ptype", "whatis", "info", "i", "show",
    "bt", "backtrace", "where", "frame", "f", "up", "down", "list", "l",
    "disassemble", "disas", "find", "pwd", "help",
    # pwndbg
    "telescope", "tele", "dq", "dd", "dw", "db", "dc", "ds", "hexdump", "vmmap", "xinfo",
    "heap", "bins", "tcachebins", "fastbins", "smallbins", "largebins", "unsortedbin",
    "arena", "arenas", "tcache", "malloc_chunk", "vis_heap_chunks", "vis", "top_chunk",
    "checksec", "got", "plt", "gotplt", "piebase", "canary", "regs", "context", "ctx",
    "search", "distance", "retaddr", "stack", "nearpc", "pdisass", "u", "elfsections",
    "procinfo", "leakfind", "probeleak", "p2p", "try_free", "find_fake_fast",
    # GEF
    "dereference", "deref", "registers", "hexdump", "memory", "elf-info", "xfiles",
    "search-pattern", "grep", "pattern", "scan", "canary", "aslr", "entry-break",
}
WHY_READ_ONLY = {"", "explain", "heap", "chunk", "events", "summary", "graph"}
# Canonical commands that must never run, even with --write: they execute code
# outside GDB's inspection, edit files, or end the session. A typed abbreviation
# of any of these (e.g. `she` for shell, `pyt` for python) is refused too, because
# GDB resolves it to the full command.
DANGER_FULL = (
    "shell", "python", "python-interactive", "pipe", "source", "make",
    "define", "document", "alias", "guile", "compile", "expression",
    "dump", "append", "restore", "generate-core-file", "gcore", "cd",
    "edit", "save", "quit", "tui", "eval",
)
DANGER_EXACT = {"!", "|", "q"}  # one-character forms GDB accepts
# These run an arbitrary trailing command, so the first word hides what runs:
# `frame apply ... shell`, `thread apply ... python`, and the -s aliases.
NESTED_EXEC = {"faas", "taas", "tfaas", "with", "commands", "command"}
NEVER_WHY = {"ask", "tui"}


def _is_danger(word: str) -> bool:
    """True if `word` is, or abbreviates, a command that must never run."""
    w = word.lower()
    if w in DANGER_EXACT:
        return True
    if len(w) < 2:
        return False  # single letters are inspection abbrevs (p, x, i, l, u, f)
    return any(full.startswith(w) for full in DANGER_FULL)


def check(cmd: str, write: bool) -> Optional[str]:
    """Why the command is refused, or None."""
    c = cmd.strip()
    if not c or "\n" in c:
        return "empty or multi-line command"
    m = re.match(r"[!|]|[A-Za-z_][\w-]*", c)
    word = m.group(0) if m else ""
    rest = c[len(word):].split()
    sub = rest[0] if rest else ""
    wl = word.lower()
    if _is_danger(word):
        return f"`{word}` is not available to the agent"
    if wl in NESTED_EXEC:
        return f"`{word}` can run an arbitrary command and is not available to the agent"
    if wl in ("frame", "f", "thread", "t") and sub.lower().startswith("ap"):
        return f"`{word} apply` can run an arbitrary command and is not available to the agent"
    if wl == "set" and sub.lower().startswith("log"):
        return "`set logging` is not available to the agent"
    if wl == "why":
        s = sub if not sub.startswith("--") else ""
        if s in NEVER_WHY:
            return f"`why {s}` is not available to the agent"
        if write or s in WHY_READ_ONLY:
            return None
        return f"`why {s}` re-runs or changes the program (the user can allow it with `why ask --write`)"
    if write:
        return None
    if wl not in READ_ONLY:
        return (f"`{word}` is not an inspection command; this session is read-only "
                f"(the user can allow changes with `why ask --write`)")
    return None


class _Observer:
    """GDB's observer mode, for one command: no writes, no inferior calls."""
    SETTINGS = ("may-write-memory", "may-write-registers", "may-call-functions")

    def __init__(self, on: bool):
        self.on = on
        self.saved: List[Tuple[str, str]] = []

    def __enter__(self):
        if not self.on:
            return self
        for s in self.SETTINGS:
            try:
                old = gdb.parameter(s)
                gdb.execute(f"set {s} off", to_string=True)
                self.saved.append((s, "on" if old else "off"))
            except (gdb.error, RuntimeError):
                pass
        return self

    def __exit__(self, *exc):
        for s, old in self.saved:
            try:
                gdb.execute(f"set {s} {old}", to_string=True)
            except gdb.error:
                pass
        return False


def run_gdb(cmd: str, write: bool) -> Tuple[str, int]:
    why_not = check(cmd, write)
    if why_not:
        return f"refused: {why_not}\n", 2
    try:
        with _Observer(not write):
            out = gdb.execute(cmd, to_string=True)
        rc = 0
    except gdb.error as e:
        out, rc = f"error: {e}\n", 1
    except Exception as e:  # a plugin command that raised
        out, rc = f"error: {type(e).__name__}: {e}\n", 1
    out = ANSI.sub("", out or "")
    if len(out) > MAX_OUTPUT:
        out = out[:MAX_OUTPUT] + f"\n[... {len(out) - MAX_OUTPUT} more characters cut: narrow the command]\n"
    return out, rc


# -- the bridge ---------------------------------------------------------------

_BRIDGE: Optional[str] = None

CLIENT = r'''#!{python}
"""Run a GDB command in the live session whydbg is serving (see whydbg/agent.py)."""
import json, os, sys, time
d = os.path.dirname(os.path.abspath(__file__))
cmd = " ".join(sys.argv[1:]) if len(sys.argv) > 1 else sys.stdin.read()
n = "%d-%d" % (os.getpid(), time.time_ns())
with open(os.path.join(d, ".req-" + n), "w") as fh:
    fh.write(cmd)
os.rename(os.path.join(d, ".req-" + n), os.path.join(d, "req-" + n))
resp, end = os.path.join(d, "resp-" + n), time.time() + 300
while not os.path.exists(resp):
    if time.time() > end or not os.path.isdir(d):
        sys.stderr.write("gdb-cmd: GDB did not answer (is `why ask` still running?)\n")
        sys.exit(3)
    time.sleep(0.02)
with open(resp) as fh:
    data = json.load(fh)
os.unlink(resp)
sys.stdout.write(data["out"])
sys.exit(data["rc"])
'''


def bridge() -> str:
    """A private directory holding the `gdb-cmd` script, one per GDB session."""
    global _BRIDGE
    if _BRIDGE and os.path.isdir(_BRIDGE):
        return _BRIDGE
    _BRIDGE = tempfile.mkdtemp(prefix="whydbg-ask-")  # mode 0700
    python = shutil.which("python3") or "/usr/bin/env python3"
    path = os.path.join(_BRIDGE, "gdb-cmd")
    with open(path, "w") as fh:
        fh.write(CLIENT.replace("{python}", python))
    os.chmod(path, 0o700)
    atexit.register(shutil.rmtree, _BRIDGE, True)
    return _BRIDGE


def serve(d: str, write: bool) -> None:
    for name in sorted(os.listdir(d)):
        if not name.startswith("req-"):
            continue
        p = os.path.join(d, name)
        try:
            with open(p) as fh:
                cmd = fh.read().strip()
            os.unlink(p)
        except OSError:
            continue
        print(f"   {gp.DIM}▸ gdb: {cmd}{gp.RESET}", flush=True)
        out, rc = run_gdb(cmd, write)
        if rc == 2:
            print(f"     {gp.YELLOW}{out.strip()}{gp.RESET}", flush=True)
        n = name[4:]
        tmp = os.path.join(d, ".resp-" + n)
        with open(tmp, "w") as fh:
            json.dump({"out": out, "rc": rc}, fh)
        os.rename(tmp, os.path.join(d, "resp-" + n))


# -- the agents ---------------------------------------------------------------

def find_agent(pref: Optional[str]) -> Optional[str]:
    for name in [pref, os.environ.get("WHYDBG_AGENT"), LAST_AGENT, *AGENTS]:
        if name and name in AGENTS and shutil.which(name):
            return name
    return None


def context(question: str, write: bool, gdb_cmd: str, followup: bool) -> str:
    access = ("You may also run, step, set breakpoints and change memory or registers: "
              "the user allowed changes for this question." if write else
              "The session is read-only: inspection commands only. Writes to memory or "
              "registers, inferior function calls and running the program are refused.")
    tool = (f"Run GDB commands in this live session with the shell command\n"
            f"    {gdb_cmd} '<gdb command>'\n"
            f"for example {gdb_cmd} 'bt full', {gdb_cmd} 'x/16gx $sp', {gdb_cmd} 'why heap', "
            f"{gdb_cmd} 'why chunk <addr>', {gdb_cmd} 'info frame'. One command per call. {access}")
    if followup:
        return (f"{question}\n\n(The GDB session may have moved on since the last answer: check "
                f"with {gdb_cmd} before relying on old values. {access})")
    parts = [
        "You are inside a live GDB session, through whydbg (a GDB plugin that explains "
        "crashes of C/C++ programs on Linux/glibc). The user is a developer, a CTF player "
        "or a security analyst at the GDB prompt.",
        f"The user asks: {question}",
        f"Program: {gdb.current_progspace().filename or '(none loaded)'}\n"
        f"Working directory: {os.getcwd()} (the sources are readable from here)",
        state(),
        tool,
        "Answer in the language of the question. Be concrete: name the line, the "
        "pointer and the bad value; for a developer say how to fix it, for a CTF "
        "player what primitive it gives. Verify with GDB rather than guess. Keep it "
        "short: the answer is read in a terminal.",
    ]
    return "\n\n".join(p for p in parts if p)


def state() -> str:
    if not gp.is_live():
        return "The program is not running (no process or core file)."
    from whydbg import integrations, analysis
    out = []
    r = integrations.instant_report()
    if r:
        out.append("whydbg's report, from the stopped process (`why`):\n"
                   + ANSI.sub("", analysis.format_report(r)))
    else:
        try:
            frame = ANSI.sub("", gdb.execute("frame", to_string=True)).strip()
        except gdb.error:
            frame = ""
        out.append(f"The program is stopped, not crashed (no crash signal).\n{frame}")
    try:
        bt = ANSI.sub("", gdb.execute("bt 12", to_string=True)).strip()
        out.append(f"Backtrace:\n{bt}")
    except gdb.error:
        pass
    return "\n\n".join(out)


def argv(agent: str, prompt: str, d: str, sid: Optional[str]) -> List[str]:
    gdb_cmd = os.path.join(d, "gdb-cmd")
    if agent == "claude":
        a = ["claude", "-p", prompt, "--output-format", "stream-json", "--verbose",
             "--permission-mode", "default",
             "--allowedTools", f"Bash({gdb_cmd}:*)", "Read", "Grep", "Glob"]
        return a + (["--resume", sid] if sid else [])
    a = ["codex", "exec", "--json", "--skip-git-repo-check", "--sandbox", "workspace-write",
         "--add-dir", d]
    return a + (["resume", sid, prompt] if sid else [prompt])


class Printer:
    """Turns the agent's JSON event stream into terminal text."""

    def __init__(self, agent: str):
        self.agent = agent
        self.session: Optional[str] = None
        self.said = False
        self.errors: List[str] = []

    def text(self, s: str) -> None:
        s = s.strip("\n")
        if s:
            print(("\n" if self.said else "") + s, flush=True)
            self.said = True

    def line(self, raw: str) -> None:
        try:
            ev = json.loads(raw)
        except ValueError:
            if raw.strip():
                self.text(raw)
            return
        if not isinstance(ev, dict):
            return
        (self.claude if self.agent == "claude" else self.codex)(ev)

    def claude(self, ev: dict) -> None:
        t = ev.get("type")
        if ev.get("session_id"):
            self.session = ev["session_id"]
        if t == "assistant":
            for c in (ev.get("message") or {}).get("content") or []:
                if c.get("type") == "text":
                    self.text(c.get("text", ""))
                elif c.get("type") == "tool_use" and c.get("name") != "Bash":
                    inp = c.get("input") or {}
                    what = inp.get("file_path") or inp.get("pattern") or ""
                    print(f"   {gp.DIM}▸ {c.get('name', '').lower()} {what}{gp.RESET}", flush=True)
        elif t == "result" and ev.get("is_error"):
            self.errors.append(str(ev.get("result") or ev.get("subtype") or "error"))

    def codex(self, ev: dict) -> None:
        t = ev.get("type", "")
        if t == "thread.started":
            self.session = ev.get("thread_id") or self.session
        item = ev.get("item") or {}
        msg = ev.get("msg") or {}  # older codex event format
        if t == "item.completed" and item.get("type") == "agent_message":
            self.text(item.get("text", ""))
        elif t == "item.completed" and item.get("type") == "file_change":
            files = ", ".join(c.get("path", "") for c in item.get("changes") or [])
            print(f"   {gp.DIM}▸ edited {files}{gp.RESET}", flush=True)
        elif msg.get("type") == "agent_message":
            self.text(msg.get("message", ""))
        elif msg.get("type") == "session_configured":
            self.session = msg.get("session_id") or self.session
        elif t in ("turn.failed", "error") or msg.get("type") == "error":
            err = ev.get("error") or msg
            self.errors.append(str(err.get("message") if isinstance(err, dict) else err)
                               if err else str(ev.get("message", "error")))


def ask(question: str, agent: Optional[str] = None, new: bool = False, write: bool = False) -> int:
    global LAST_AGENT
    name = find_agent(agent)
    if name is None:
        want = f"`{agent}`" if agent else "Claude Code (`claude`) or Codex (`codex`)"
        print(f"whydbg: {want} not found on PATH. Install it and log in once from a shell; "
              f"`why ask` then runs it here.")
        return 1
    LAST_AGENT = name
    if new:
        SESSIONS.pop(name, None)
    sid = SESSIONS.get(name)
    d = bridge()
    question = question.strip() or ("Why did this program crash? Explain the root cause, "
                                    "then how to fix it (or, if this is a CTF binary, what it gives an attacker).")
    prompt = context(question, write, os.path.join(d, "gdb-cmd"), followup=bool(sid))
    label = {"claude": "Claude Code", "codex": "Codex"}[name]
    mode = "may change the program" if write else "read-only GDB access"
    print(f"{gp.DIM}whydbg ▸ asking {label}{' (follow-up)' if sid else ''} · {mode} · Ctrl-C stops{gp.RESET}",
          flush=True)
    env = dict(os.environ, WHYDBG_GDB_CMD=os.path.join(d, "gdb-cmd"))
    env["PATH"] = d + os.pathsep + env.get("PATH", "")
    try:
        # Codex runs with --sandbox workspace-write; anchor its workspace to the
        # private bridge dir `d` so it can write the IPC files but not the sources
        # (it still reads them). Claude has no Write/Edit tool, so it keeps the
        # source dir as cwd.
        cwd = d if name == "codex" else None
        proc = subprocess.Popen(argv(name, prompt, d, sid), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=cwd)
    except OSError as e:
        print(f"whydbg: could not start {name}: {e}")
        return 1
    out = Printer(name)
    bufs = {proc.stdout: b"", proc.stderr: b""}
    err_tail: List[str] = []
    try:
        open_fds = [proc.stdout, proc.stderr]
        while open_fds:
            ready, _, _ = select.select(open_fds, [], [], 0.05)
            for f in ready:
                chunk = os.read(f.fileno(), 65536)
                if not chunk:
                    open_fds.remove(f)
                    continue
                bufs[f] += chunk
                *lines, bufs[f] = bufs[f].split(b"\n")
                for ln in lines:
                    s = ln.decode("utf-8", "replace")
                    if f is proc.stdout:
                        out.line(s)
                    elif s.strip():
                        err_tail = (err_tail + [s])[-8:]
            serve(d, write)
        for f, rest in bufs.items():
            if rest.strip():
                (out.line if f is proc.stdout else err_tail.append)(rest.decode("utf-8", "replace"))
        rc = proc.wait()
    except KeyboardInterrupt:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        print(f"\n{gp.DIM}whydbg ▸ stopped{gp.RESET}")
        return 130
    finally:
        for name_ in os.listdir(d):
            if name_.startswith(("req-", "resp-", ".req-", ".resp-")):
                try:
                    os.unlink(os.path.join(d, name_))
                except OSError:
                    pass
    if out.session:
        SESSIONS[name] = out.session
    if rc != 0 or out.errors:
        detail = "; ".join(out.errors) or "\n".join(err_tail[-4:]) or f"exit status {rc}"
        print(f"{gp.RED}whydbg: {name} failed: {detail}{gp.RESET}")
        if "login" in detail.lower() or "auth" in detail.lower():
            print(f"   log in once from a shell (`{name}`), then ask again")
        return rc or 1
    if not out.said:
        print(f"{gp.DIM}whydbg ▸ {name} gave no answer{gp.RESET}")
    else:
        print(f"{gp.DIM}whydbg ▸ `why ask <question>` follows up · `why ask --new` starts over{gp.RESET}")
    return 0
