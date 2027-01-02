"""`why fix`: a candidate source change for the bug whydbg just named.

These are template hints keyed to the bug class, not computed or guaranteed
patches: whydbg prints them and never edits a file. Each maps the verdict to a
candidate change for that kind of bug, with the real variable names where they
can be read from the frame."""
from __future__ import annotations

from typing import Optional, Tuple

from whydbg import gdb_plugin as gp


def _null_ptr_name(r: dict) -> Optional[str]:
    """The local pointer that was NULL and used at the crash."""
    for p in r.get("pointers", []):
        if p.get("used_at_crash") and 0 <= (p.get("value") or 1) <= 0xfff:
            return p["name"]
    return None


def _crash_ptr_name(r: dict) -> Optional[str]:
    """The pointer the crash used -- freed/dangling first, else any used one."""
    ptrs = r.get("pointers", [])
    for p in ptrs:
        if p.get("used_at_crash") and p.get("status") in ("dangling", "reused"):
            return p["name"]
    for p in ptrs:
        if p.get("used_at_crash"):
            return p["name"]
    return None


def _buffer(r: dict) -> Tuple[Optional[str], Optional[int]]:
    """The overflowed buffer's name and size, when known (stack arrays)."""
    arrays = r.get("stack_arrays") or []
    if arrays:
        a = max(arrays, key=lambda x: x.get("size", 0))
        return a.get("name"), a.get("size")
    return None, None


def suggest_fix(r: dict) -> dict:
    v = r.get("verdict") or {}
    kind = v.get("kind")
    f: dict = {"kind": kind, "site": r.get("crash_site") or {},
               "line": (r.get("crash_line") or "").strip(),
               "title": None, "steps": [], "patch": None}

    if kind == "null-deref":
        name = _null_ptr_name(r) or "ptr"
        f["title"] = f"guard `{name}` before it is dereferenced"
        f["patch"] = f"if ({name} == NULL)\n    return;   /* or handle the missing value */"
        f["steps"] = [f"`{name}` is NULL where the crash reads through it.",
                      "add the check just before the use, or fix the caller that passed NULL."]
    elif kind == "use-after-free":
        name = _crash_ptr_name(r) or "ptr"
        f["title"] = f"stop using `{name}` after it is freed"
        f["patch"] = (f"free({name});\n{name} = NULL;   /* then guard later uses: if ({name}) ... */")
        f["steps"] = [f"`{name}` is read after the block it points to was freed.",
                      "null the pointer at the free and check it before use, or move the free "
                      "after the last use."]
    elif kind == "double-free":
        name = _crash_ptr_name(r) or "ptr"
        f["title"] = f"free `{name}` only once"
        f["patch"] = f"free({name});\n{name} = NULL;   /* a later free(NULL) is a safe no-op */"
        f["steps"] = ["remove the duplicate free, or null the pointer after the first free so "
                      "the second call does nothing."]
    elif kind in ("heap-overflow", "stack-buffer-overflow", "out-of-bounds"):
        buf, size = _buffer(r)
        b = buf or "buf"
        n = str(size) if size else "N"
        f["title"] = f"bound the write to `{b}`"
        f["patch"] = (f"if (i < {n})\n    {b}[i] = ...;   /* or snprintf/strncpy with {n} */")
        f["steps"] = [f"the write ran past `{b}`" + (f" ({size} bytes)" if size else "") + ".",
                      "clamp the index or length to the buffer's size before writing."]
    elif kind == "assertion-failed":
        expr = (r.get("assertion") or {}).get("expr") or "cond"
        f["title"] = "meet the assertion, or validate before the call"
        f["patch"] = f"if (!({expr}))\n    return;   /* handle the bad input */"
        f["steps"] = [f"the assertion `{expr}` failed.",
                      "validate the input at the caller before the call, or handle the case here "
                      "instead of asserting."]
    elif kind == "memory-corruption":
        name = _crash_ptr_name(r)
        f["title"] = "a stray write corrupted the heap -- find and bound it"
        f["patch"] = (f"free({name});\n{name} = NULL;   /* if it is a use-after-free */"
                      if name else None)
        f["steps"] = ["the crash read corrupted heap memory: a use-after-free or an overflow "
                      "wrote where it should not.",
                      "run `why trace` (or `why record on` + `why rewind`) to pin the exact write, "
                      "then null the freed pointer or bound the overflowing write."]
    elif kind == "divide-by-zero":
        f["title"] = "guard the divisor"
        f["patch"] = "if (divisor != 0)\n    q = a / divisor;   /* else handle it */"
        f["steps"] = ["check the divisor is non-zero before dividing, or validate the input that "
                      "produced it."]
    return f


def format_fix(f: dict) -> str:
    C = gp
    if not f.get("title"):
        return (f"whydbg: no automatic fix for a {f.get('kind') or 'crash'} of this kind; "
                f"run `why` for the cause.")
    width = 72
    head = " \u2692 CANDIDATE FIX "
    tail = " review before applying \u00b7 whydbg edits no files "
    dash = "\u2500" * max(2, width - len(head) - len(tail))
    out = ["",
           f"{C.CYAN}{C.BOLD}{head}{C.RESET}{C.DIM}{dash}{C.RESET}{C.CYAN}{tail}{C.RESET}",
           "",
           f"   {C.BOLD}{f['title']}{C.RESET}"]
    site = f.get("site") or {}
    if site.get("file") and site.get("line"):
        func = f" ({site['func']})" if site.get("func") else ""
        out.append(f"   {C.DIM}at {site['file']}:{site['line']}{func}{C.RESET}")
    if f.get("patch"):
        out.append("")
        for ln in f["patch"].splitlines():
            out.append(f"   {C.GREEN}+ {ln}{C.RESET}")
    if f.get("steps"):
        out.append("")
        for s in f["steps"]:
            out.append(f"   {C.DIM}\u2022 {s}{C.RESET}")
    return "\n".join(out)
