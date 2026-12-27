"""What whydbg needs from an ELF file, without GDB: load segments, sections,
symbols, PLT/GOT names, and function bounds from .eh_frame.

.eh_frame is there in stripped binaries too (the C++ runtime and the
unwinder need it), so it gives every function's start and end where the
symbol table is gone. 64-bit little-endian only, like the rest of whydbg.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


@dataclass
class Section:
    name: str
    type: int
    addr: int
    offset: int
    size: int
    entsize: int = 0
    link: int = 0
    info: int = 0


@dataclass
class Symbol:
    name: str
    value: int
    size: int
    kind: str  # "func", "object", other


@dataclass
class Function:
    start: int
    end: int
    name: Optional[str] = None  # None: no symbol (stripped)
    how: str = ".eh_frame"  # where the bounds come from


@dataclass
class Elf:
    path: str
    data: bytes = field(repr=False)
    type: int = 0
    machine: int = 0
    entry: int = 0
    loads: List[Tuple[int, int, int, int]] = field(default_factory=list)  # vaddr, memsz, offset, flags
    sections: Dict[str, Section] = field(default_factory=dict)
    _symbols: Optional[List[Symbol]] = field(default=None, repr=False)
    _functions: Optional[List[Function]] = field(default=None, repr=False)

    @property
    def pie(self) -> bool:
        return self.type == 3

    @property
    def link_base(self) -> int:
        """The lowest load address in the file: what a mapping's start corresponds to."""
        return min((v for v, _m, _o, _f in self.loads), default=0) & ~0xFFF

    def read(self, vaddr: int, size: int) -> bytes:
        for v, memsz, off, _f in self.loads:
            if v <= vaddr < v + memsz:
                o = off + vaddr - v
                return self.data[o:o + size]
        return b""

    # -- symbols ---------------------------------------------------------------

    def symbols(self) -> List[Symbol]:
        if self._symbols is None:
            out: List[Symbol] = []
            for sec in self.sections.values():
                if sec.type not in (2, 11) or not sec.entsize:  # SHT_SYMTAB, SHT_DYNSYM
                    continue
                strtab = list(self.sections.values())[sec.link] if sec.link < len(self.sections) else None
                for i in range(sec.size // sec.entsize):
                    name_off, info, _other, shndx, value, size = struct.unpack_from(
                        "<IBBHQQ", self.data, sec.offset + i * sec.entsize)
                    if not value or shndx == 0:
                        continue
                    name = _cstr(self.data, strtab.offset + name_off) if strtab else ""
                    kind = {2: "func", 1: "object"}.get(info & 0xF, "other")
                    out.append(Symbol(name, value, size, kind))
            self._symbols = out
        return self._symbols

    def symbol_at(self, vaddr: int) -> Optional[Symbol]:
        best = None
        for s in self.symbols():
            if s.kind == "func" and s.value <= vaddr < s.value + max(s.size, 1):
                if best is None or s.value > best.value:
                    best = s
        return best

    def got(self) -> Dict[str, int]:
        """Imported function name -> its GOT slot address (from .rela.plt)."""
        out: Dict[str, int] = {}
        rela = self.sections.get(".rela.plt")
        dynsym = self.sections.get(".dynsym")
        dynstr = self.sections.get(".dynstr")
        if not (rela and dynsym and dynstr):
            return out
        for i in range(rela.size // 24):
            r_offset, r_info, _addend = struct.unpack_from("<QQq", self.data, rela.offset + i * 24)
            sym = r_info >> 32
            name_off, = struct.unpack_from("<I", self.data, dynsym.offset + sym * dynsym.entsize)
            out[_cstr(self.data, dynstr.offset + name_off)] = r_offset
        return out

    # -- functions ---------------------------------------------------------------

    def functions(self) -> List[Function]:
        """Every function: .eh_frame ranges, named from the symbol table when it is there."""
        if self._functions is None:
            byname = {}
            for s in self.symbols():
                if s.kind == "func" and s.size:
                    byname.setdefault(s.value, s)
            funcs: Dict[int, Function] = {}
            for start, end in self.fde_ranges():
                s = byname.get(start)
                funcs[start] = Function(start, end, s.name if s else None)
            for start, s in byname.items():
                if start not in funcs and self._in_text(start):
                    funcs[start] = Function(start, start + s.size, s.name, "symbols")
            if not any(f.name is None for f in funcs.values()) and not self.fde_ranges():
                # no .eh_frame (old AArch64 toolchains): starts from direct call
                # targets and prologues; each function ends where the next begins
                text = self.sections.get(".text")
                starts = sorted(set(self.scan_starts()) - set(funcs))
                if text and starts:
                    every = sorted(set(starts) | set(funcs) | {text.addr + text.size})
                    for i, st in enumerate(every[:-1]):
                        if st not in funcs:
                            funcs[st] = Function(st, every[i + 1], None, "call targets and prologues")
            self._functions = sorted(funcs.values(), key=lambda f: f.start)
        return self._functions

    def function_at(self, vaddr: int) -> Optional[Function]:
        best = None
        for f in self.functions():
            if f.start <= vaddr < f.end and (best is None or f.start > best.start):
                best = f
        return best

    def scan_starts(self) -> List[int]:
        """Function starts guessed from the code itself: AArch64 `bl` targets and
        `stp x29, x30, [sp, #-N]!` prologues; x86-64 `endbr64` and `push %rbp;
        mov %rsp,%rbp`."""
        text = self.sections.get(".text")
        if not text:
            return []
        code = self.data[text.offset:text.offset + text.size]
        out = set()
        if self.machine == 183:  # EM_AARCH64
            for i in range(0, len(code) - 3, 4):
                w, = struct.unpack_from("<I", code, i)
                if w & 0xFC000000 == 0x94000000:  # bl imm26
                    imm = w & 0x3FFFFFF
                    if imm & 0x2000000:
                        imm -= 1 << 26
                    t = text.addr + i + imm * 4
                    if text.addr <= t < text.addr + text.size:
                        out.add(t)
                elif w & 0xFFC07FFF == 0xA9807BFD:  # stp x29, x30, [sp, #imm]!
                    out.add(text.addr + i)
        elif self.machine == 62:  # EM_X86_64
            for pat in (b"\xf3\x0f\x1e\xfa", b"\x55\x48\x89\xe5"):
                i = code.find(pat)
                while i >= 0:
                    if not (pat[0] == 0x55 and code[max(0, i - 4):i] == b"\xf3\x0f\x1e\xfa"):
                        out.add(text.addr + i)
                    i = code.find(pat, i + 1)
        return sorted(out)

    def _in_text(self, vaddr: int) -> bool:
        return any(v <= vaddr < v + m and f & 1 for v, m, _o, f in self.loads)

    def fde_ranges(self) -> List[Tuple[int, int]]:
        sec = self.sections.get(".eh_frame")
        if not sec:
            return []
        try:
            return parse_eh_frame(self.data[sec.offset:sec.offset + sec.size], sec.addr)
        except (struct.error, IndexError, ValueError):
            return []


def load(path: str) -> Optional[Elf]:
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    return parse(path, data)


def parse(path: str, data: bytes) -> Optional[Elf]:
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None
    e = Elf(path, data)
    e.type, e.machine = struct.unpack_from("<HH", data, 16)
    e.entry, e_phoff, e_shoff = struct.unpack_from("<QQQ", data, 24)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", data, 54)
    for i in range(e_phnum):
        p_type, p_flags, p_offset, p_vaddr, _pa, _filesz, p_memsz = struct.unpack_from(
            "<IIQQQQQ", data, e_phoff + i * e_phentsize)
        if p_type == 1:  # PT_LOAD
            e.loads.append((p_vaddr, p_memsz, p_offset, p_flags))
    raw = []
    for i in range(e_shnum):
        try:
            raw.append(struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize))
        except struct.error:
            break
    if raw and e_shstrndx < len(raw):
        stroff = raw[e_shstrndx][4]
        for idx, (name, typ, _flags, addr, off, size, link, info, _align, entsize) in enumerate(raw):
            sname = _cstr(data, stroff + name) or f"#{idx}"
            # keep the index order: symbol tables refer to their string table by index
            e.sections[sname if sname not in e.sections else f"{sname}#{idx}"] = Section(
                sname, typ, addr, off, size, entsize, link, info)
    return e


def _cstr(data: bytes, off: int) -> str:
    end = data.find(b"\0", off)
    return data[off:end if end >= 0 else len(data)].decode("latin-1")


# -- .eh_frame -------------------------------------------------------------------

def _uleb(b: bytes, i: int) -> Tuple[int, int]:
    v = shift = 0
    while True:
        byte = b[i]
        i += 1
        v |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return v, i


def _sleb(b: bytes, i: int) -> Tuple[int, int]:
    v = shift = 0
    while True:
        byte = b[i]
        i += 1
        v |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            if byte & 0x40:
                v -= 1 << shift
            return v, i


def _encoded(b: bytes, i: int, enc: int, base_addr: int) -> Tuple[int, int]:
    """A DW_EH_PE_* encoded pointer at b[i]; base_addr is b[0]'s address."""
    fmt = enc & 0x0F
    at = i
    if fmt == 0x00:
        v, = struct.unpack_from("<Q", b, i); i += 8
    elif fmt == 0x01:
        v, i = _uleb(b, i)
    elif fmt == 0x02:
        v, = struct.unpack_from("<H", b, i); i += 2
    elif fmt == 0x03:
        v, = struct.unpack_from("<I", b, i); i += 4
    elif fmt == 0x04:
        v, = struct.unpack_from("<Q", b, i); i += 8
    elif fmt == 0x09:
        v, i = _sleb(b, i)
    elif fmt == 0x0A:
        v, = struct.unpack_from("<h", b, i); i += 2
    elif fmt == 0x0B:
        v, = struct.unpack_from("<i", b, i); i += 4
    elif fmt == 0x0C:
        v, = struct.unpack_from("<q", b, i); i += 8
    else:
        raise ValueError(f"pointer encoding {enc:#x}")
    if enc & 0x70 == 0x10:  # pcrel
        v += base_addr + at
    return v & 0xFFFFFFFFFFFFFFFF, i


def parse_eh_frame(b: bytes, addr: int) -> List[Tuple[int, int]]:
    """(start, end) of every FDE in an .eh_frame section loaded at addr."""
    cies: Dict[int, int] = {}  # CIE offset -> FDE pointer encoding
    out: List[Tuple[int, int]] = []
    i = 0
    while i + 4 <= len(b):
        start = i
        length, = struct.unpack_from("<I", b, i)
        i += 4
        if length == 0:
            break
        if length == 0xFFFFFFFF:
            length, = struct.unpack_from("<Q", b, i)
            i += 8
        body = i
        end = body + length
        cie_id, = struct.unpack_from("<I", b, i)
        if cie_id == 0:
            j = i + 4
            version = b[j]; j += 1
            aug_end = b.index(b"\0", j)
            aug = b[j:aug_end].decode("latin-1"); j = aug_end + 1
            _, j = _uleb(b, j)  # code alignment
            _, j = _sleb(b, j)  # data alignment
            if version == 1:
                j += 1
            else:
                _, j = _uleb(b, j)
            enc = 0x00
            if aug.startswith("z"):
                _, j = _uleb(b, j)
                for ch in aug[1:]:
                    if ch == "R":
                        enc = b[j]; j += 1
                    elif ch == "P":
                        penc = b[j]; j += 1
                        _, j = _encoded(b, j, penc, addr)
                    elif ch == "L":
                        j += 1
            cies[start] = enc
        else:
            cie = i - cie_id
            enc = cies.get(cie, 0x1B)
            j = i + 4
            pc_begin, j = _encoded(b, j, enc, addr)
            pc_range, j = _encoded(b, j, enc & 0x0F, addr)
            if pc_begin and pc_range:
                out.append((pc_begin, pc_begin + pc_range))
        i = end
    return out
