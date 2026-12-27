"""Show whydbg's verdict inside pwndbg's context and GEF's context panes.

Both tools redraw their context on every stop; whydbg adds one section that
is empty unless the program crashed. With a panel in place the separate
one-line crash hint is not printed (the panel already shows it).
"""

from __future__ import annotations

import textwrap
from typing import List, Optional

import gdb  # type: ignore

from whydbg import gdb_plugin as gp

_CACHE: dict = {}
ACTIVE: Optional[str] = None  # "pwndbg" or "gef" once a panel is registered


def _key() -> Optional[tuple]:
    try:
        pc = int(gdb.parse_and_eval("$pc"))
    except gdb.error:
        return None
    return gdb.selected_inferior().pid, pc


def instant_report() -> Optional[dict]:
    """The instant verdict for the current stop, computed once per stop."""
    from whydbg import analysis, asan
    k = _key()
    if k is None:
        return None
    if k in _CACHE:
        return _CACHE[k]
    r = None
    try:
        crashed = asan.stopped_in_report() or bool(analysis.signal_info().get("name") in
                                                    list(gp.CRASH_SIGNALS) + ["SIGFPE"])
        if crashed:
            with gp.quiet():
                r = analysis.explain_crash(rerun=False)
    except Exception:
        r = None
    _CACHE.clear()
    _CACHE[k] = r
    return r


def panel_lines(width: int) -> List[str]:
    from whydbg import analysis, timeline as tl
    r = instant_report()
    if not r:
        return []
    v = r["verdict"]
    width = max(40, min(width or 100, 160))
    if v["kind"] == "unknown":
        return [f"{gp.DIM}no verdict from memory alone: `why trace` re-runs it to find out{gp.RESET}"]
    title = analysis.KIND_TITLE.get(v["kind"], v["kind"]).upper()
    out = [f"{gp.RED}{gp.BOLD}✖ {title}{gp.RESET}"]
    out += textwrap.wrap(tl.verdict_body(v), width - 2)
    ex = r.get("exploit") or {}
    if ex.get("rating"):
        out.append(f"{gp.BOLD}{ex['rating']}{gp.RESET} {gp.DIM}{ex['reason']}{gp.RESET}")
        for line in ex.get("lines", [])[:3]:
            out += ["▸ " + l if i == 0 else "  " + l for i, l in enumerate(textwrap.wrap(line, width - 4))]
    out.append(f"{gp.DIM}`why` for the details · `why trace` finds the bad write{gp.RESET}")
    return out


# -------------------------------------------------------------------- pwndbg

def _pwndbg() -> bool:
    try:
        import pwndbg.commands.context as ctx  # type: ignore
        import pwndbg.ui  # type: ignore
    except Exception:
        return False

    def context_why(target=None, with_banner=True, width=None, height=None, **_kw):
        lines = panel_lines(width or 100)
        if lines and with_banner:
            lines.insert(0, pwndbg.ui.banner("whydbg", target=target, width=width))
        return lines

    if "w" in ctx.context_sections and ctx.context_sections["w"].__name__ != "context_why":
        return False  # the letter is taken
    ctx.context_sections["w"] = context_why
    sections = list(ctx.config_context_sections.split())
    if "why" not in sections:
        try:
            gdb.execute("set context-sections " + " ".join(sections + ["why"]), to_string=True)
        except gdb.error:
            return False
        if "why" not in ctx.config_context_sections.split():
            try:  # older pwndbg: set the value on the parameter object
                ctx.config_context_sections.value = " ".join(sections + ["why"])
            except Exception:
                return False
    return True


# ----------------------------------------------------------------------- GEF

def _gef() -> bool:
    import __main__
    register = getattr(__main__, "register_external_context_pane", None)
    if register is None:
        return False
    gef_print = getattr(__main__, "gef_print", print)

    def display():
        for line in panel_lines(gp_width()):
            gef_print(line)

    def title():
        return "whydbg"

    def condition():
        return bool(instant_report())

    register("whydbg", display, title, condition)
    return True


def gp_width() -> int:
    from whydbg import analysis
    return analysis._width()


def setup(_event=None) -> None:
    """Register the panel with whichever of pwndbg and GEF is loaded (either
    may be sourced after whydbg, so this also runs at the first stop)."""
    global ACTIVE
    if ACTIVE:
        return
    for name, fn in (("pwndbg", _pwndbg), ("gef", _gef)):
        try:
            if fn():
                ACTIVE = name
                return
        except Exception:
            continue
