"""Reverse-execution root cause: walk a recorded run backwards to the exact
lines that wrote the memory the crash fell over -- no re-run, deterministic,
and sound on nondeterministic bugs.

`why trace` re-runs the program from the start (and gives up when the second
run does not crash the same way). When GDB's execution history is on (`why
record on` before `run`), `why rewind` instead reverse-executes the *same*
run: it puts a hardware watchpoint on the bytes the crash used and
reverse-continues to each write, newest first. The result is the real
timeline of that one run -- where the block was set up, and where it was
overwritten after being freed -- with no second run to disagree with.

`record full` is software and works on every architecture GDB supports;
`record btrace` uses hardware trace (Intel PT) where present, far cheaper but
x86-only. Either feeds the same reverse walk.
"""
from __future__ import annotations

from typing import Dict, List, Optional

import gdb  # type: ignore

from whydbg import gdb_plugin as gp

_MAX_WRITES = 16   # per address: a block rarely changes a slot more than this
_MAX_ADDRS = 4     # distinct suspect addresses to walk

# GDB's software `record full` single-steps every instruction, and it can
# segfault *itself* while stepping through glibc's abort path (the deep
# backtrace printer behind "free(): double free detected"). Stopping at the
# entry to that path keeps GDB alive with the history up to it intact -- which
# is all rewind needs, because the free and the overwrite happen before it.
_ABORT_GUARDS = ("malloc_printerr", "__libc_message", "__assert_fail",
                 "__stack_chk_fail", "abort")
_GUARD_BPS: list = []


def mode() -> str:
    """'full', 'btrace', or '' when no execution history is active."""
    try:
        info = gdb.execute("info record", to_string=True)
    except gdb.error:
        return ""
    if "No record" in info or "not currently active" in info:
        return ""
    if "btrace" in info.lower():
        return "btrace"
    return "full"


def active() -> bool:
    return bool(mode())


def record_on(kind: str = "full") -> str:
    """Turn on execution history. kind: 'full' (any arch) or 'btrace' (x86 PT).
    Returns the mode actually started, or raises gdb.GdbError."""
    if not gp.is_live():
        raise gdb.GdbError("whydbg: nothing is running yet. Start the program first "
                           "(`break main`, `run`), then `why record on`, then `continue`.")
    want = "btrace" if kind == "btrace" else "full"
    try:
        gdb.execute(f"record {want}", to_string=True)
    except gdb.error as e:
        if want == "btrace":  # PT missing or not x86: fall back to software record
            gdb.execute("record full", to_string=True)
            _tame_record()
            want = "full"
        else:
            raise gdb.GdbError(f"whydbg: could not start recording: {e}")
    if want == "full":   # btrace does not single-step, so it needs no guard
        _tame_record()
        _arm_guards()
    return want


def _tame_record() -> None:
    """Keep software `record full` from hanging a long run. When the history
    buffer fills, GDB otherwise asks 'Delete the oldest recorded...? (y or n)'
    -- and in batch/script mode there is no one to answer, so it hangs forever.
    `stop-at-limit off` makes the buffer circular instead: it silently drops the
    oldest history and runs on, so `why rewind` keeps the most recent writes,
    which is what a reverse walk needs. (It cannot help the separate case where
    recording a multi-megabyte memory loop crashes GDB itself -- an upstream
    GDB bug; record_on warns about that.)"""
    try:
        gdb.execute("set record full stop-at-limit off", to_string=True)
    except gdb.error:
        pass


def _arm_guards() -> None:
    """Breakpoint glibc's abort entry points so software record stops before the
    path that can crash GDB itself."""
    _disarm_guards()
    for sym in _ABORT_GUARDS:
        try:
            gdb.parse_and_eval(sym)   # resolves? raises (no print) if the symbol is absent
        except gdb.error:
            continue                  # not in this libc; skip quietly, no stderr warning
        try:
            _GUARD_BPS.append(gdb.Breakpoint(sym, internal=True))
        except gdb.error:
            pass


def _disarm_guards() -> None:
    for bp in _GUARD_BPS:
        try:
            bp.delete()
        except gdb.error:
            pass
    _GUARD_BPS.clear()


def record_off() -> None:
    _disarm_guards()
    try:
        gdb.execute("record stop", to_string=True)
    except gdb.error:
        pass


def _goto_end() -> None:
    """Return the session to the crash (the end of history) after a reverse walk."""
    try:
        gdb.execute("record goto end", to_string=True)
    except gdb.error:
        pass


def _silence_on() -> None:
    """Send GDB's own output (watchpoint hits, 'Old/New value', end-of-history
    notices) to nowhere during the reverse walk -- reverse-continue prints them
    itself, outside to_string, so they would otherwise flood the screen."""
    for cmd in ("set logging redirect on", "set logging file /dev/null"):
        try:
            gdb.execute(cmd, to_string=True)
        except gdb.error:
            pass
    for en in ("set logging enabled on", "set logging on"):
        try:
            gdb.execute(en, to_string=True)
            return
        except gdb.error:
            continue


def _silence_off() -> None:
    for en in ("set logging enabled off", "set logging off"):
        try:
            gdb.execute(en, to_string=True)
            break
        except gdb.error:
            continue
    try:
        gdb.execute("set logging redirect off", to_string=True)
    except gdb.error:
        pass


def _loc(f: "gdb.Frame") -> dict:
    sal = f.find_sal()
    return {
        "pc": int(f.pc()),
        "func": f.name() or gp.pc_label(f.pc()),
        "file": sal.symtab.filename if sal.symtab else None,
        "line": sal.line if (sal.symtab and sal.line) else None,
    }


def _frame_now() -> dict:
    """The writing instruction, plus the nearest user caller when the write is
    inside libc (memcpy, strcpy, ...), so the report names the user's line."""
    try:
        f = gdb.newest_frame()
    except gdb.error:
        return {"pc": None, "func": None, "file": None, "line": None, "via": None}
    here = _loc(f)
    here["via"] = None
    if gp.is_system_frame(f):
        up = f.older()
        while up is not None and gp.is_system_frame(up):
            up = up.older()
        if up is not None:
            caller = _loc(up)
            caller["via"] = here["func"]  # e.g. called memcpy
            return caller
    return here


def _read_qword(addr: int) -> Optional[int]:
    try:
        return int(gdb.parse_and_eval(f"*(unsigned long*){addr}"))
    except (gdb.error, gdb.MemoryError):
        return None


def _walk_one(addr: int) -> List[dict]:
    """Reverse-continue to every write of the 8 bytes at `addr`, newest first."""
    addr &= ~7
    writes: List[dict] = []
    try:
        wp = gdb.Breakpoint(f"*(unsigned long*){addr}", type=gdb.BP_WATCHPOINT,
                            wp_class=gdb.WP_WRITE, internal=True)
    except gdb.error:
        return writes
    wp.silent = True  # suppress the per-hit "Old value/New value" announcement
    try:
        last_pc = None
        for _ in range(_MAX_WRITES):
            before = _read_qword(addr)   # the slot's value just after this write
            try:
                # reverse-continue's stop text is not captured by to_string
                # (like `continue`), so judge the stop by the state afterwards.
                gdb.execute("reverse-continue", to_string=True)
            except gdb.error:
                break
            after = _read_qword(addr)    # the value before the write existed
            fr = _frame_now()
            if fr["pc"] is None or fr["pc"] == last_pc:
                break  # no progress: ran to the start of recorded history
            if before is None or after is None or before == after:
                break  # stopped without crossing a write to this slot: done
            last_pc = fr["pc"]
            fr["set_to"] = hex(before)   # what this write stored
            fr["was"] = hex(after)       # what it held before
            writes.append(fr)
    finally:
        try:
            wp.delete()
        except gdb.error:
            pass
    return writes


_FREE_FRAMES = ("_int_free", "__libc_free", "__GI___libc_free", "cfree")
_MALLOC_FRAMES = ("_int_malloc", "__libc_malloc", "__GI___libc_malloc")


def _abort_info() -> Optional[dict]:
    """When stopped at a glibc abort guard (malloc_printerr), find the chunk the
    allocator was handling and the error string -- so rewind can watch that
    chunk even though no crash signal set the usual suspects. Returns
    {'user': addr, 'msg': str} or None."""
    try:
        f = gdb.newest_frame()
    except gdb.error:
        return None
    msg = None
    hdr = 2 * (8 if gp.WORD == 8 else 4) if hasattr(gp, "WORD") else 16
    while f is not None:
        name = f.name() or ""
        if name == "malloc_printerr":
            try:
                msg = gdb.parse_and_eval("str").string()
            except (gdb.error, Exception):
                msg = None
        if name in _FREE_FRAMES:
            for var, is_chunk in (("p", True), ("mem", False)):
                try:
                    v = int(f.read_var(var))
                except (ValueError, gdb.error):
                    continue
                if v:
                    # the user line that called this free (the one that aborted)
                    site = f.older()
                    while site is not None and gp.is_system_frame(site):
                        site = site.older()
                    return {"user": v + hdr if is_chunk else v, "msg": msg,
                            "site": _loc(site) if site is not None else None}
        if name in _MALLOC_FRAMES:
            for var in ("victim", "p"):
                try:
                    v = int(f.read_var(var))
                except (ValueError, gdb.error):
                    continue
                if v:
                    return {"user": v + hdr, "msg": msg}
        f = f.older()
    return None


def rewind(report: dict) -> dict:
    """From a crash with execution history on, build the write timeline of the
    memory the crash used. `report` is analysis.explain_crash(rerun=False)."""
    res: dict = {"ok": False, "mode": mode(), "addrs": [], "error": None}
    if not res["mode"]:
        res["error"] = ("no execution history: run `why record on` before `run` "
                        "(or `why record btrace` on x86 for a cheaper hardware trace)")
        return res
    if not gp.is_live():
        res["error"] = "the recorded process is gone; rewind needs the live recorded run"
        return res

    # Addresses the crash fell over, most telling first.
    cands: List[tuple] = []
    # A glibc abort (double free / corruption) sets no crash suspects: watch the
    # chunk the allocator choked on. free() writes tcache next (user+0) and key
    # (user+8), so both frees of a double free land in the timeline.
    ab = _abort_info()
    if ab:
        res["abort_msg"] = ab["msg"]
        res["abort_site"] = ab.get("site")
        cands.append((ab["user"] & ~7, "the freed chunk's tcache link"))
        cands.append(((ab["user"] + 8) & ~7, "the freed chunk's tcache key"))
    for sl in report.get("suspect_locations", []):
        cands.append((sl["addr"] & ~7, sl.get("reason", "")))
    for p in report.get("pointers", []):
        v = p.get("value")
        if v:
            cands.append((v & ~7, "a pointer the crash used"))
    seen, picked = set(), []
    for a, why in cands:
        if a in seen or _read_qword(a) is None:
            continue
        seen.add(a)
        picked.append((a, why))
        if len(picked) >= _MAX_ADDRS:
            break

    _silence_on()
    try:
        for a, why in picked:
            writes = _walk_one(a)
            _goto_end()  # reset to the crash before the next address
            if writes:
                res["addrs"].append({"addr": a, "reason": why, "writes": writes})
    finally:
        _goto_end()
        _silence_off()

    res["ok"] = bool(res["addrs"])
    if not res["ok"] and res["error"] is None:
        res["error"] = ("history is on but no write to the suspect memory is in it; "
                        "the overwrite may predate `why record on` -- record from `main`")
    return res


def format_rewind(res: dict) -> str:
    C = gp
    if not res.get("ok"):
        return f"{C.YELLOW}why rewind:{C.RESET} {res.get('error') or 'nothing to show'}"
    tag = "hardware trace" if res["mode"] == "btrace" else "recorded run"
    out = [f"{C.BOLD}Rewind{C.RESET}  the writes to the crashed memory, from the "
           f"{tag} -- newest first, no re-run"]
    if res.get("abort_msg"):
        out.append(f"   {C.DIM}glibc aborted: \"{res['abort_msg']}\"{C.RESET}")
    st = res.get("abort_site")
    if st and st.get("file") and st.get("line"):
        out.append(f"   {C.MAGENTA}freed again{C.RESET}  {st['func']} "
                   f"({st['file']}:{st['line']}){C.DIM} - the free that aborted; "
                   f"the earlier free is in the timeline below{C.RESET}")
    for blk in res["addrs"]:
        out.append(f"\n   {C.CYAN}0x{blk['addr']:x}{C.RESET}"
                   + (f"  {C.DIM}({blk['reason']}){C.RESET}" if blk["reason"] else ""))
        for w in blk["writes"]:
            loc = (f"{w['func']} ({w['file']}:{w['line']})"
                   if w["file"] and w["line"] else
                   (w["func"] or f"0x{w['pc']:x}"))
            via = f" {C.DIM}via {w['via']}{C.RESET}" if w.get("via") else ""
            val = f"  {C.DIM}set to {w['set_to']}{C.RESET}" if w.get("set_to") else ""
            out.append(f"     {C.MAGENTA}wrote{C.RESET}  {loc}{via}{val}")
    return "\n".join(out)


def _eval_in_scope(expr: str):
    """Evaluate `expr` in the selected frame; if it is not visible there (e.g.
    the crash is in libc), climb to the frames where it is. Returns (value,
    error)."""
    try:
        return gdb.parse_and_eval(expr), None
    except gdb.error as e:
        first = str(e)
    try:
        saved = gdb.selected_frame()
    except gdb.error:
        saved = None
    try:
        f = gdb.newest_frame()
    except gdb.error:
        return None, first
    while f is not None:
        try:
            f.select()
            return gdb.parse_and_eval(expr), None
        except gdb.error:
            f = f.older()
    if saved is not None:
        try:
            saved.select()
        except gdb.error:
            pass
    return None, first


def why_expr(expr: str) -> dict:
    """"Why is this value what it is?" -- reverse-execute the recorded run to
    the writes that set `expr`, for any lvalue, at any point, not just the
    crash. Needs execution history (`why record on`)."""
    res: dict = {"ok": False, "expr": expr, "error": None, "parse_error": False,
                 "writes": [], "value": None, "addr": None}
    if not active():
        res["error"] = ("no execution history -- `why record on`, reproduce, then "
                        f"`why {expr}`")
        return res
    val, err = _eval_in_scope(expr)
    if val is None:
        res["error"] = err
        res["parse_error"] = True
        return res
    addr = val.address
    if addr is None:
        res["error"] = f"`{expr}` has no address; ask about a variable or `*ptr`, not a computed value"
        return res
    res["addr"] = int(addr)
    try:
        res["value"] = int(val)
    except (gdb.error, Exception):
        res["value"] = None
    _silence_on()
    try:
        res["writes"] = _walk_one(int(addr))
        _goto_end()   # leave execution back at the end, not in the past
    finally:
        _silence_off()
    res["ok"] = True
    return res


def format_expr(res: dict) -> str:
    C = gp
    if res.get("error"):
        hint = ("  (and not a `why` subcommand; `help why`)" if res.get("parse_error") else "")
        return f"whydbg: {res['error']}{hint}"
    expr, writes = res["expr"], res["writes"]
    val = res.get("value")
    vs = f" = {val:#x}" if isinstance(val, int) else ""
    out = [f"{C.BOLD}Why is `{expr}`{vs}?{C.RESET}  {C.DIM}the writes that set it, "
           f"newest first, from the recorded run{C.RESET}"]
    if not writes:
        out.append(f"   {C.DIM}no write to it in the recording -- set before recording began, "
                   f"or never written{C.RESET}")
        return "\n".join(out)
    for w in writes:
        loc = (f"{w['func']} ({w['file']}:{w['line']})"
               if w.get("file") and w.get("line") else
               (w.get("func") or f"0x{w['pc']:x}"))
        via = f" {C.DIM}via {w['via']}{C.RESET}" if w.get("via") else ""
        val_s = f"  {C.DIM}set to {w['set_to']}{C.RESET}" if w.get("set_to") else ""
        out.append(f"   {C.MAGENTA}wrote{C.RESET}  {loc}{via}{val_s}")
    return "\n".join(out)
