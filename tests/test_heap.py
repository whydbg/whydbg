"""Heap parser tests against synthetic glibc memory (no GDB needed)."""

import struct

from whydbg import heap as h

BASE = 0x555555559000


class Mem:
    def __init__(self, base: int, size: int):
        self.base = base
        self.buf = bytearray(size)

    def q(self, addr: int, val: int) -> None:
        struct.pack_into("<Q", self.buf, addr - self.base, val)

    def w(self, addr: int, val: int) -> None:
        struct.pack_into("<H", self.buf, addr - self.base, val)

    def read(self, addr: int, n: int) -> bytes:
        off = addr - self.base
        if off < 0 or off + n > len(self.buf):
            raise ValueError("out of range")
        return bytes(self.buf[off : off + n])

    @property
    def end(self) -> int:
        return self.base + len(self.buf)


def build(sizes, total=0x1000):
    """Lay out tcache chunk + chunks of `sizes` + top. All PREV_INUSE set."""
    m = Mem(BASE, total)
    addrs = []
    addr = BASE
    for size in [h.TCACHE_CHUNK_SIZE] + list(sizes):
        m.q(addr + 8, size | h.PREV_INUSE)
        addrs.append(addr)
        addr += size
    m.q(addr + 8, (m.end - addr) | h.PREV_INUSE)
    addrs.append(addr)
    return m, addrs


def tcache_push(m, tcache_addr, chunk_addr, size):
    idx = size // 16 - 2
    counts = tcache_addr + 16
    entries = counts + 2 * h.TCACHE_MAX_BINS
    head = struct.unpack_from("<Q", m.buf, entries + 8 * idx - m.base)[0]
    user = chunk_addr + 16
    m.q(user, (user >> 12) ^ head)  # safe-linked next
    m.q(entries + 8 * idx, user)
    cnt = struct.unpack_from("<H", m.buf, counts + 2 * idx - m.base)[0]
    m.w(counts + 2 * idx, cnt + 1)


def test_walk_marks_top_and_sizes():
    m, addrs = build([0x20, 0x30])
    heap = h.parse_heap(m.read, m.base, m.end)
    assert [c.addr for c in heap.chunks] == addrs
    assert [c.size for c in heap.chunks[:3]] == [0x290, 0x20, 0x30]
    assert heap.chunks[-1].state == "top"
    assert heap.issues == []


def test_free_detected_by_prev_inuse_of_next():
    m, addrs = build([0x90, 0x20])
    m.q(addrs[2] + 8, 0x20)  # clear PREV_INUSE: chunk at addrs[1] is free
    heap = h.parse_heap(m.read, m.base, m.end)
    assert heap.chunks[1].state == "free"
    assert heap.chunks[2].state == "in-use"


def test_tcache_bins_labelled():
    m, addrs = build([0x20, 0x20, 0x30])
    tcache_push(m, addrs[0], addrs[1], 0x20)
    tcache_push(m, addrs[0], addrs[2], 0x20)
    heap = h.parse_heap(m.read, m.base, m.end)
    assert heap.chunks[1].bins == ["tcache[0x20]"]
    assert heap.chunks[2].bins == ["tcache[0x20]"]
    assert heap.chunks[3].bins == []
    assert heap.issues == []


def test_tcache_cycle_reported_as_double_free():
    m, addrs = build([0x20])
    tcache_push(m, addrs[0], addrs[1], 0x20)
    tcache_push(m, addrs[0], addrs[1], 0x20)  # same chunk twice
    heap = h.parse_heap(m.read, m.base, m.end)
    assert any("double free" in i.message for i in heap.issues)


def test_tcache_entry_with_wrong_size_flagged():
    m, addrs = build([0x20, 0x40])
    tcache_push(m, addrs[0], addrs[2], 0x20)  # 0x40 chunk in 0x20 bin
    heap = h.parse_heap(m.read, m.base, m.end)
    assert any("size 0x40" in i.message for i in heap.issues)


def test_corrupt_size_stops_walk():
    m, addrs = build([0x20, 0x20])
    m.q(addrs[2] + 8, 0x4141414141414141)
    heap = h.parse_heap(m.read, m.base, m.end)
    assert len(heap.chunks) == 2
    assert heap.issues[0].addr == addrs[2]
    assert "corrupt" in heap.issues[0].message


def test_fastbin_and_unsorted_from_arena():
    m, addrs = build([0x20, 0x90, 0x20])
    # fastbin[0x20] -> addrs[1], fd mangled with pos=&fd, terminates in 0
    m.q(addrs[1] + 16, ((addrs[1] + 16) >> 12) ^ 0)
    # unsorted bin with one chunk (addrs[2]); header pseudo-chunk outside heap
    bins_addr = 0x7FFFF7E19B70
    header = bins_addr - 16
    m.q(addrs[2] + 16, header)  # fd
    m.q(addrs[2] + 24, header)  # bk
    bins = [header, header] * 127
    bins[0] = bins[1] = addrs[2]
    # every other bin is empty: fd == its own header
    for i in range(1, 127):
        bins[2 * i] = bins[2 * i + 1] = bins_addr + 2 * i * 8 - 16
    arena = h.ArenaInfo(top=addrs[-1], fastbins=[addrs[1]] + [0] * 9, bins=bins, bins_addr=bins_addr)
    heap = h.parse_heap(m.read, m.base, m.end, arena)
    assert heap.chunks[1].bins == ["fastbin[0x20]"]
    assert heap.chunks[2].bins == ["unsorted"]
    assert heap.arena_parsed
