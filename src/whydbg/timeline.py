"""Heap timeline model shared by the TUI (and mirrored by the HTML report).

Turns report data (events, re-run writes, crash) into ordered steps and
answers "what did the heap look like at step i". Pure Python, no GDB.
Accepts addresses as ints or hex strings (JSON reports use hex strings).
"""

from __future__ import annotations

import math
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

CRASH_ORDER = 1e18
ALLOC_KINDS = ("malloc", "calloc", "realloc")


def num(v) -> Optional[int]:
    if v is None:
        return None
    if isinstance(v, str):
        return int(v, 16) if v.startswith(("0x", "0X")) else int(v)
    return int(v)


def site_str(f: Optional[dict]) -> str:
    if not f:
        return "??"
    if f.get("file"):
        return f"{f.get('func') or '??'} ({os.path.basename(f['file'])}:{f['line']})"
    pc = num(f.get("pc"))
    return f"{f.get('func') or '??'} ({hex(pc) if pc is not None else '?'})"


@dataclass
class Step:
    order: float
    kind: str  # malloc | calloc | realloc | free | write | crash
    seq: Optional[int] = None
    addr: Optional[int] = None
    size: Optional[int] = None
    site: Optional[dict] = None
    old: Optional[int] = None
    new: Optional[int] = None
    via: Optional[str] = None
    signal: Optional[str] = None
    line: Optional[str] = None

    @property
    def is_alloc(self) -> bool:
        return self.kind in ALLOC_KINDS and self.size is not None

    @property
    def is_free(self) -> bool:
        return self.kind == "free" or (self.kind == "realloc" and self.size is None)

    def label(self) -> str:
        if self.kind == "crash":
            return f"crash {self.signal}"
        if self.kind == "write":
            return f"write {value_str(self.new)}"
        if self.size is None and self.kind == "realloc":
            return f"#{self.seq} realloc: moved, old freed"
        size = f"({self.size})" if self.size is not None else ""
        return f"#{self.seq} {self.kind}{size}"

    def describe(self) -> str:
        if self.kind == "crash":
            return f"crash {self.signal} at {site_str(self.site)}  {self.line or ''}".rstrip()
        if self.kind == "write":
            old = "?" if self.old is None else hex(self.old)
            return (f"write {hex(self.addr)}: {old} -> {value_str(self.new)}"
                    f"  at {site_str(self.site)} via {self.via}")
        if self.size is None and self.kind == "realloc":
            return (f"#{self.seq} realloc moved the block away: {hex(self.addr or 0)} is freed"
                    f"  at {site_str(self.site)}")
        size = f"({self.size})" if self.size is not None else ""
        return f"#{self.seq} {self.kind}{size} {hex(self.addr or 0)}  at {site_str(self.site)}"


def chunk_of(user: int, size: Optional[int]) -> int:
    return user - 16


def chunk_size(size: Optional[int]) -> int:
    return max(0x20, ((size or 0) + 8 + 15) & ~15)


def build_steps(data: dict) -> List[Step]:
    steps: List[Step] = []
    for e in data.get("events", []):
        frames = e.get("frames") or []
        steps.append(Step(e["seq"], e["kind"], e["seq"], num(e["addr"]), e.get("size"),
                          frames[0] if frames else None))
    ex = data.get("explain")
    if ex:
        for w in ((ex.get("rerun") or {}).get("writes") or []):
            if not w.get("allocator"):
                steps.append(Step(w["after_seq"] + 0.5, "write", addr=num(w["addr"]),
                                  site=w.get("site"), old=num(w.get("old")), new=num(w.get("new")),
                                  via=w.get("via")))
        steps.append(Step(CRASH_ORDER, "crash", site=ex.get("crash_site"),
                          signal=(ex.get("signal") or {}).get("name"), line=ex.get("crash_line")))
    steps.sort(key=lambda s: s.order)
    return steps


def chain_orders(data: dict) -> Set[float]:
    ex = data.get("explain") or {}
    return {CRASH_ORDER if s["kind"] == "crash" else s["order"] for s in ex.get("chain", [])}


@dataclass
class Block:
    addr: int  # chunk address
    size: int  # chunk size
    span: int  # largest requested size seen (user bytes)

    def hit(self, a: int) -> bool:
        """size field + user data. prev_size belongs to the previous block's data."""
        return self.addr + 8 <= a < self.addr + 16 + self.span


def blocks(steps: List[Step], heap: Optional[dict]) -> List[Block]:
    lo = num(heap["start"]) if heap else 0
    hi = num(heap["end"]) if heap else 1 << 64
    out: Dict[int, Block] = {}
    for s in steps:
        if not s.is_alloc or not s.addr:
            continue
        c = chunk_of(s.addr, s.size)
        if not lo <= c < hi:
            continue
        b = out.get(c)
        if b is None:
            out[c] = Block(c, chunk_size(s.size), s.size or 1)
        else:
            b.size = max(b.size, chunk_size(s.size))
            b.span = max(b.span, s.size or 1)
    return sorted(out.values(), key=lambda b: b.addr)


@dataclass
class BlockState:
    user: int
    live: bool
    seq: Optional[int]
    site: Optional[dict]
    size: Optional[int]
    history: List[Step] = field(default_factory=list)


@dataclass
class Snapshot:
    blocks: Dict[int, BlockState]
    writes: List[Step]
    crashed: bool


def state_at(steps: List[Step], i: int) -> Snapshot:
    st: Dict[int, BlockState] = {}
    writes: List[Step] = []
    crashed = False
    for s in steps[: i + 1]:
        if s.kind == "write":
            writes.append(s)
            continue
        if s.kind == "crash":
            crashed = True
            continue
        if not s.addr:
            continue
        if s.is_free:
            for b in st.values():
                if b.user == s.addr and b.live:
                    b.live = False
                    b.history.append(s)
        elif s.is_alloc:
            c = chunk_of(s.addr, s.size)
            prev = st.get(c)
            st[c] = BlockState(s.addr, True, s.seq, s.site, s.size,
                               (prev.history if prev else []) + [s])
    return Snapshot(st, writes, crashed)


def block_width(b: Block) -> int:
    """Terminal cells for a block: grows with log2 of its size."""
    return int(9 + 2 * math.log2(max(b.size, 16) / 16))


def relevant_blocks(all_blocks: List[Block], data: dict, steps: List[Step], around: int = 2) -> List[Block]:
    """Blocks in the cause chain (and written by the culprit), plus neighbours.

    Real programs have thousands of blocks; the map shows these by default."""
    ex = data.get("explain") or {}
    hot: Set[int] = set()
    for s in ex.get("chain", []):
        a = num(s.get("addr"))
        if a:
            hot.add(a)
    for s in steps:
        if s.kind == "write" and s.addr:
            hot.add(s.addr)
    for p in ex.get("pointers", []):
        if p.get("used_at_crash"):
            hot.add(num(p["value"]))
    idx = {k for k, b in enumerate(all_blocks)
           if any(b.addr <= a < b.addr + max(b.size, 16 + b.span) for a in hot)}
    keep = sorted({j for k in idx for j in range(k - around, k + around + 1)
                   if 0 <= j < len(all_blocks)})
    return [all_blocks[j] for j in keep] or all_blocks[: 12]


def hexdump(hexstr: str, base: int, width: int = 16) -> List[str]:
    data = bytes.fromhex(hexstr)
    out = []
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        text = "".join(chr(c) if 32 <= c < 127 else "." for c in chunk)
        out.append(f"{base + off:x}  {chunk.hex(' '):<{width * 3}} {text}")
    return out


KIND_TITLE = {
    "use-after-free": "use after free",
    "heap-overflow": "heap buffer overflow",
    "double-free": "double free",
    "invalid-free": "invalid free",
    "stack-buffer-overflow": "stack buffer overflow",
    "null-deref": "null pointer dereference",
    "memory-corruption": "memory corruption",
    "control-flow-hijack": "control-flow hijack",
    "out-of-bounds": "out-of-bounds access",
    "type-confusion": "type confusion (code used as data)",
    "uninitialized": "uninitialized memory",
    "stack-exhaustion": "stack exhaustion (runaway recursion)",
    "assertion-failed": "assertion failed",
    "divide-by-zero": "divide by zero",
    "rust-panic": "Rust panic",
    "index-out-of-bounds": "index out of bounds",
    "unknown": "crash",
}


def race_note(events, crash_thread: int = 0) -> str:
    """When the allocate, free and crash did not all happen on one thread, the
    bug is a data race: two threads reached the block without synchronizing.
    `events` are tracker Events (each with a `.thread`); 0 means unknown."""
    ts = {getattr(e, "thread", 0) for e in events if e is not None}
    ts.discard(0)
    if crash_thread:
        ts.add(crash_thread)
    ordered = sorted(ts)
    if len(ordered) >= 2:
        names = ", ".join(f"#{t}" for t in ordered)
        return ("; this spans threads " + names + ", so it is a data race -- two "
                "threads reached the same block without synchronizing")
    return ""


def text_of(v: Optional[int]) -> Optional[str]:
    """The 64-bit value as text when it is mostly printable ("session/"), else None."""
    if v is None:
        return None
    b = v.to_bytes(8, "little").rstrip(b"\0")
    if len(b) >= 4 and all(32 <= c < 127 for c in b):
        return b.decode()
    return None


def value_str(v: Optional[int]) -> str:
    if v is None:
        return "?"
    t = text_of(v)
    return f'"{t}"' if t else f"0x{v:x}"


def verdict_body(verdict: dict) -> str:
    """The verdict text without its "kind:" prefix."""
    body = verdict.get("text", "")
    kind = verdict.get("kind", "")
    for prefix in (kind, kind.replace("-", " "), KIND_TITLE.get(kind, kind)):
        if prefix and body.startswith(prefix + ": "):
            body = body[len(prefix) + 2:]
            break
    return body


def story(chain: List[dict]) -> List[dict]:
    """The cause chain as labelled steps (allocated, wrote, freed, reused, crashed).

    A byte-by-byte copy into one word shows up as several writes from the same
    line: keep one, with the final value."""
    out: List[dict] = []
    seen = set()
    for st in chain:
        k = st["kind"]
        if k == "write":
            prev = out[-1] if out else None
            if prev and prev["kind"] == "write" and prev["addr"] == st["addr"] and prev["site"] == st["site"]:
                prev["new"] = st["new"]
                continue
            out.append(dict(st, label="wrote"))
        elif k == "crash":
            out.append(dict(st, label="crashed"))
        elif st.get("size") is None:
            out.append(dict(st, label="moved" if k == "realloc" else "freed"))
        else:
            out.append(dict(st, label="reused" if st.get("addr") in seen else "allocated"))
            seen.add(st.get("addr"))
    return out
