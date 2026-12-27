"""Allocation history: who allocated, who freed, in what order.

Pure Python. The GDB layer feeds events in; queries answer
"which allocation does this address belong to, and what happened to it".
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class Frame:
    pc: int
    func: Optional[str]
    file: Optional[str]
    line: Optional[int]

    def __str__(self) -> str:
        where = f"{self.file}:{self.line}" if self.file else f"0x{self.pc:x}"
        return f"{self.func or '??'} at {where}"

    def to_dict(self) -> dict:
        return {"pc": self.pc, "func": self.func, "file": self.file, "line": self.line}


@dataclass
class Event:
    seq: int
    kind: str  # "malloc" | "calloc" | "realloc" | "free"
    addr: int  # user pointer
    size: Optional[int]  # requested size (None for free)
    frames: List[Frame] = field(default_factory=list)
    thread: int = 0  # GDB global thread num that made the call (0 = unknown)

    @property
    def site(self) -> str:
        return str(self.frames[0]) if self.frames else "??"

    def to_dict(self) -> dict:
        return {
            "seq": self.seq,
            "kind": self.kind,
            "addr": self.addr,
            "size": self.size,
            "thread": self.thread,
            "frames": [f.to_dict() for f in self.frames],
        }


@dataclass
class Allocation:
    alloc: Event
    free: Optional[Event] = None

    @property
    def addr(self) -> int:
        return self.alloc.addr

    @property
    def size(self) -> int:
        return self.alloc.size or 0

    @property
    def live(self) -> bool:
        return self.free is None

    def contains(self, addr: int) -> bool:
        return self.addr <= addr < self.addr + max(self.size, 1)

    @property
    def chunk_addr(self) -> int:
        return self.addr - 16

    @property
    def chunk_size(self) -> int:
        """glibc request2size on 64-bit: header 8 bytes, 16-byte aligned, min 0x20."""
        return max(0x20, (self.size + 8 + 15) & ~15)

    def chunk_contains(self, addr: int) -> bool:
        """True for the chunk's size field and the user data.

        prev_size (the first 8 bytes) is not included: it overlaps the last
        8 bytes of the previous chunk's user data."""
        return self.chunk_addr + 8 <= addr < max(self.addr + self.size, self.addr)

    def to_dict(self) -> dict:
        return {
            "addr": self.addr,
            "size": self.size,
            "live": self.live,
            "alloc": self.alloc.to_dict(),
            "free": self.free.to_dict() if self.free else None,
        }


class Tracker:
    def __init__(self) -> None:
        self.events: List[Event] = []
        self.allocations: List[Allocation] = []
        self._live: Dict[int, Allocation] = {}
        self.anomalies: List[dict] = []

    def _next_seq(self) -> int:
        return len(self.events) + 1

    def on_alloc(self, kind: str, addr: int, size: int, frames: List[Frame],
                 thread: int = 0) -> Event:
        ev = Event(self._next_seq(), kind, addr, size, frames, thread)
        self.events.append(ev)
        if not addr:
            return ev
        if addr in self._live:
            prev = self._live[addr].alloc.seq
            self._anomaly("overlapping-alloc", ev, addr, [prev],
                          f"#{ev.seq}: {kind} returned 0x{addr:x}, already live since #{prev}")
        a = Allocation(ev)
        self.allocations.append(a)
        self._live[addr] = a
        return ev

    def on_free(self, addr: int, frames: List[Frame], kind: str = "free",
                thread: int = 0) -> Event:
        ev = Event(self._next_seq(), kind, addr, None, frames, thread)
        self.events.append(ev)
        if not addr:
            return ev
        a = self._live.pop(addr, None)
        if a is not None:
            a.free = ev
            return ev
        prev = self._latest_exact(addr)
        if prev is not None and prev.free is not None:
            self._anomaly("double-free", ev, addr, [prev.alloc.seq, prev.free.seq],
                          f"#{ev.seq}: double free of 0x{addr:x} "
                          f"(allocated #{prev.alloc.seq}, freed #{prev.free.seq})")
        else:
            self._anomaly("invalid-free", ev, addr, [],
                          f"#{ev.seq}: free of untracked pointer 0x{addr:x}")
        return ev

    def _anomaly(self, kind: str, ev: Event, addr: int, related: List[int], message: str) -> None:
        self.anomalies.append(
            {"kind": kind, "seq": ev.seq, "addr": addr, "related": related, "message": message}
        )

    def undo_last_free(self) -> Optional[Event]:
        """The program crashed inside its last free(): that free never finished.

        Undo it so the block counts as live again. Frees that were already
        flagged (double or invalid free) stay: they are the evidence."""
        if not self.events or self.events[-1].kind != "free":
            return None
        ev = self.events[-1]
        if any(a["seq"] == ev.seq for a in self.anomalies):
            return None
        for a in reversed(self.allocations):
            if a.free is ev:
                a.free = None
                self._live[a.addr] = a
                self.events.pop()
                return ev
        return None

    def event(self, seq: int) -> Optional[Event]:
        return self.events[seq - 1] if 0 < seq <= len(self.events) else None

    def chunk_history(self, addr: int) -> List[Allocation]:
        """Allocations whose chunk (header included) covered addr, oldest first."""
        return [a for a in self.allocations if a.chunk_contains(addr)]

    def _latest_exact(self, addr: int) -> Optional[Allocation]:
        for a in reversed(self.allocations):
            if a.addr == addr:
                return a
        return None

    def history(self, addr: int) -> List[Allocation]:
        """All allocations whose range covered ``addr``, oldest first."""
        return [a for a in self.allocations if a.contains(addr)]

    def current(self, addr: int) -> Optional[Allocation]:
        """The live allocation covering ``addr``, if any."""
        for a in reversed(self.allocations):
            if a.live and a.contains(addr):
                return a
        return None

    def clear(self) -> None:
        self.__init__()
