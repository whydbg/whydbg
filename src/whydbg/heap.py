"""glibc malloc heap parsing.

Pure Python: every function takes a ``read(addr, size) -> bytes`` callable,
so the parser can be tested against synthetic memory without GDB.

Covers glibc 2.23 and later on 64-bit targets (x86-64, aarch64): 16-byte
chunk alignment; tcache from 2.26 (8-bit counts until 2.29, 16-bit after);
safe-linking of tcache and fastbin ``fd`` pointers from 2.32. ``Layout``
says which applies; the default is a current glibc.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterator, List, Optional

Reader = Callable[[int, int], bytes]

SIZE_SZ = 8
CHUNK_HDR = 2 * SIZE_SZ
MALLOC_ALIGN = 16
PREV_INUSE = 0x1
IS_MMAPPED = 0x2
NON_MAIN_ARENA = 0x4
SIZE_BITS = PREV_INUSE | IS_MMAPPED | NON_MAIN_ARENA

TCACHE_MAX_BINS = 64
# tcache_perthread_struct: uint16_t counts[64]; tcache_entry *entries[64];
TCACHE_STRUCT_SIZE = TCACHE_MAX_BINS * 2 + TCACHE_MAX_BINS * 8
TCACHE_CHUNK_SIZE = TCACHE_STRUCT_SIZE + CHUNK_HDR  # 0x290
TCACHE_CHUNK_SIZE_OLD = TCACHE_MAX_BINS * 1 + TCACHE_MAX_BINS * 8 + CHUNK_HDR  # 0x250, < 2.30
NFASTBINS = 10
NBINS = 128


@dataclass(frozen=True)
class Layout:
    """What differs between glibc versions."""

    version: tuple = (2, 39)

    @property
    def safe_linking(self) -> bool:
        return self.version >= (2, 32)

    @property
    def tcache(self) -> bool:
        return self.version >= (2, 26)

    @property
    def tcache_count_size(self) -> int:
        return 2 if self.version >= (2, 30) else 1

    @property
    def tcache_chunk_size(self) -> int:
        return TCACHE_CHUNK_SIZE if self.tcache_count_size == 2 else TCACHE_CHUNK_SIZE_OLD

    @property
    def arena_top_offset(self) -> int:
        """offsetof(struct malloc_state, top): have_fastchunks came in 2.27."""
        return 0x60 if self.version >= (2, 27) else 0x58

    def reveal(self, pos: int, stored: int) -> int:
        return reveal(pos, stored) if self.safe_linking else stored

    @property
    def name(self) -> str:
        return "glibc %d.%d" % self.version


CURRENT = Layout()

# Guards against corrupted, cyclic free lists.
MAX_LIST_WALK = 4096


def u64(b: bytes) -> int:
    return struct.unpack("<Q", b)[0]


def u16(b: bytes) -> int:
    return struct.unpack("<H", b)[0]


def reveal(pos: int, stored: int) -> int:
    """Undo glibc safe-linking: PROTECT_PTR(pos, ptr) = (pos >> 12) ^ ptr."""
    return (pos >> 12) ^ stored


@dataclass
class Chunk:
    addr: int  # address of the chunk header (prev_size field)
    size: int  # chunk size without flag bits
    flags: int
    in_use: bool = True
    is_top: bool = False
    bins: List[str] = field(default_factory=list)  # e.g. ["tcache[0x20]"]

    @property
    def user(self) -> int:
        return self.addr + CHUNK_HDR

    @property
    def user_size(self) -> int:
        return self.size - CHUNK_HDR

    @property
    def state(self) -> str:
        if self.is_top:
            return "top"
        if self.bins:
            return "free"
        return "in-use" if self.in_use else "free"

    def contains(self, addr: int) -> bool:
        return self.addr <= addr < self.addr + self.size

    def to_dict(self) -> dict:
        return {
            "addr": self.addr,
            "user": self.user,
            "size": self.size,
            "flags": self.flags,
            "state": self.state,
            "bins": list(self.bins),
        }


@dataclass
class HeapIssue:
    addr: int
    message: str

    def to_dict(self) -> dict:
        return {"addr": self.addr, "message": self.message}


@dataclass
class ArenaInfo:
    """Arena fields the parser needs, read by the caller (needs libc symbols)."""

    top: int
    fastbins: List[int]  # fastbinsY[] heads, chunk addresses (mangled fd inside)
    bins: List[int]  # flattened bins[] array: fd, bk pairs
    bins_addr: int  # address of bins[0] in target memory


@dataclass
class Heap:
    start: int
    end: int
    chunks: List[Chunk]
    issues: List[HeapIssue]
    arena_parsed: bool
    layout: Layout = CURRENT

    def find(self, addr: int) -> Optional[Chunk]:
        for c in self.chunks:
            if c.contains(addr):
                return c
        return None

    def to_dict(self) -> dict:
        return {
            "start": self.start,
            "end": self.end,
            "arena_parsed": self.arena_parsed,
            "chunks": [c.to_dict() for c in self.chunks],
            "issues": [i.to_dict() for i in self.issues],
        }


def walk_chunks(read: Reader, start: int, end: int, issues: List[HeapIssue]) -> List[Chunk]:
    """Walk contiguous chunks from ``start`` until ``end`` or a corrupt size."""
    chunks: List[Chunk] = []
    addr = start
    while addr + CHUNK_HDR <= end:
        raw = u64(read(addr + SIZE_SZ, SIZE_SZ))
        size = raw & ~SIZE_BITS
        flags = raw & SIZE_BITS
        if size < CHUNK_HDR or size % MALLOC_ALIGN or addr + size > end:
            issues.append(HeapIssue(addr, f"corrupt chunk size field 0x{raw:x}"))
            break
        chunks.append(Chunk(addr, size, flags))
        addr += size

    # A chunk is in use when the next chunk's PREV_INUSE bit is set.
    for cur, nxt in zip(chunks, chunks[1:]):
        cur.in_use = bool(nxt.flags & PREV_INUSE)
    if chunks and addr == end:
        chunks[-1].is_top = True
        chunks[-1].in_use = False
    return chunks


def parse_tcache(read: Reader, tcache_chunk: Chunk, layout: Layout = CURRENT) -> Dict[int, List[int]]:
    """Return {chunk_size: [chunk addrs]} for each non-empty tcache bin."""
    base = tcache_chunk.user
    n = layout.tcache_count_size
    raw = read(base, n * TCACHE_MAX_BINS)
    counts = list(raw) if n == 1 else [u16(raw[2 * i:2 * i + 2]) for i in range(TCACHE_MAX_BINS)]
    entries_base = base + n * TCACHE_MAX_BINS
    result: Dict[int, List[int]] = {}
    for i in range(TCACHE_MAX_BINS):
        entry = u64(read(entries_base + 8 * i, 8))  # head is not mangled
        if not counts[i] and not entry:
            continue
        size = (i + 2) * MALLOC_ALIGN  # tidx2usize + header: 0x20, 0x30, ...
        result[size] = _walk_single(read, entry, limit=max(counts[i], 1) + 8, user_ptrs=True,
                                    layout=layout)
    return result


def tcache_entries(read: Reader, tcache_chunk: Chunk, layout: Layout = CURRENT) -> Dict[int, int]:
    """{chunk_size: head user pointer} straight from tcache_perthread_struct."""
    base = tcache_chunk.user + layout.tcache_count_size * TCACHE_MAX_BINS
    out = {}
    for i in range(TCACHE_MAX_BINS):
        e = u64(read(base + 8 * i, 8))
        if e:
            out[(i + 2) * MALLOC_ALIGN] = e
    return out


def _walk_single(read: Reader, head: int, limit: int, user_ptrs: bool,
                 layout: Layout = CURRENT) -> List[int]:
    """Walk a safe-linked singly linked list. Returns chunk addresses."""
    out: List[int] = []
    seen = set()
    ptr = head
    while ptr and len(out) < min(limit, MAX_LIST_WALK):
        chunk = ptr - CHUNK_HDR if user_ptrs else ptr
        if chunk in seen:
            out.append(chunk)  # record the repeat; caller reports the cycle
            break
        seen.add(chunk)
        out.append(chunk)
        fd_pos = ptr if user_ptrs else ptr + CHUNK_HDR
        try:
            ptr = layout.reveal(fd_pos, u64(read(fd_pos, 8)))
        except Exception:
            break
    return out


def parse_arena_bins(read: Reader, arena: ArenaInfo, layout: Layout = CURRENT) -> Dict[str, List[int]]:
    """Return {bin name: [chunk addrs]} for fastbins and the regular bins."""
    result: Dict[str, List[int]] = {}
    for i, head in enumerate(arena.fastbins):
        if head:
            size = (i + 2) * MALLOC_ALIGN
            result[f"fastbin[0x{size:x}]"] = _walk_single(read, head, MAX_LIST_WALK, user_ptrs=False,
                                                          layout=layout)

    # bins[] holds fd/bk pairs; bin i (1-based) header pseudo-chunk sits at
    # &bins[2*(i-1)] - 2*SIZE_SZ, so that header->fd == bins[2*(i-1)].
    for i in range(len(arena.bins) // 2):
        fd = arena.bins[2 * i]
        header = arena.bins_addr + 2 * i * 8 - CHUNK_HDR
        if fd == header:
            continue
        name = "unsorted" if i == 0 else f"bin[{i + 1}]"
        result[name] = _walk_double(read, fd, header)
    return result


def _walk_double(read: Reader, fd: int, header: int) -> List[int]:
    out: List[int] = []
    seen = set()
    cur = fd
    while cur != header and cur and len(out) < MAX_LIST_WALK:
        if cur in seen:
            out.append(cur)
            break
        seen.add(cur)
        out.append(cur)
        try:
            cur = u64(read(cur + CHUNK_HDR, 8))
        except Exception:
            break
    return out


def parse_heap(
    read: Reader,
    start: int,
    end: int,
    arena: Optional[ArenaInfo] = None,
    layout: Layout = CURRENT,
) -> Heap:
    """Parse the main heap ([heap] mapping) into chunks with free-bin labels."""
    issues: List[HeapIssue] = []
    chunks = walk_chunks(read, start, end, issues)
    by_addr = {c.addr: c for c in chunks}

    def label(lists: Dict, fmt: Callable[[object], str]) -> None:
        for key, addrs in lists.items():
            name = fmt(key)
            if len(addrs) != len(set(addrs)):
                issues.append(HeapIssue(addrs[-1], f"{name} list contains a cycle (double free?)"))
            for a in dict.fromkeys(addrs):
                c = by_addr.get(a)
                if c is None:
                    issues.append(HeapIssue(a, f"{name} entry points outside parsed chunks"))
                    continue
                c.bins.append(name)
                if name.startswith(("tcache", "fastbin")):
                    want = int(name[name.index("[") + 1 : -1], 16)
                    if c.size != want:
                        issues.append(
                            HeapIssue(a, f"{name} entry has size 0x{c.size:x} (fd overwrite?)")
                        )

    if chunks and layout.tcache and chunks[0].size == layout.tcache_chunk_size:
        label(parse_tcache(read, chunks[0], layout), lambda s: f"tcache[0x{s:x}]")

    if arena is not None:
        label(parse_arena_bins(read, arena, layout), lambda n: str(n))
        top = by_addr.get(arena.top)
        if top is not None:
            top.is_top = True

    return Heap(start, end, chunks, issues, arena_parsed=arena is not None, layout=layout)


def arena_from_words(words: List[int], addr: int, layout: Layout = CURRENT) -> ArenaInfo:
    """Build ArenaInfo from the qwords of a malloc_state at ``addr``."""
    first = (layout.arena_top_offset - NFASTBINS * 8) // 8
    top_i = layout.arena_top_offset // 8
    fast = words[first:first + NFASTBINS]
    bins = words[top_i + 2:top_i + 2 + 2 * NBINS - 2]
    return ArenaInfo(words[top_i], fast, bins, addr + layout.arena_top_offset + 16)


def find_arena(words: List[int], base: int, heap_start: int, heap_end: int,
               layout: Layout = CURRENT) -> Optional[int]:
    """Find main_arena in libc's writable data without symbols.

    ``words`` are the qwords at ``base``. The arena's ``top`` points into the
    heap, and an empty unsorted bin points back at its own header (&top), or
    to a chunk in the heap.
    """
    top_off = layout.arena_top_offset
    for i, w in enumerate(words):
        if not heap_start <= w < heap_end or i + 3 >= len(words):
            continue
        top_addr = base + 8 * i
        fd, bk = words[i + 2], words[i + 3]
        ok = lambda p: p == top_addr or heap_start <= p < heap_end
        if not (ok(fd) and ok(bk)):
            continue
        # every other small bin must also be empty (points to itself) or into the heap
        good = 0
        for j in range(1, 8):
            k = i + 2 + 2 * j
            if k + 1 >= len(words):
                break
            hdr = base + 8 * k - 16
            if all(p == hdr or heap_start <= p < heap_end for p in (words[k], words[k + 1])):
                good += 1
        if good >= 6 and i * 8 >= top_off:
            return top_addr - top_off
    return None
