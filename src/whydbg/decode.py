"""Instruction decoding for the recorder: which registers an instruction names,
whether it is a call, and the memory it touches. Pure functions, no GDB, so
they can be unit-tested. x86-64 (AT&T) and AArch64.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional


@dataclass
class Access:
    addr: int
    size: int
    store: bool
    value: Optional[int] = None  # the bytes there after the instruction


# -- decoding --------------------------------------------------------------------

X86_REG = re.compile(r"%([a-z][a-z0-9]{1,4})")
A64_REG = re.compile(r"\b([xw](?:[12]?\d|30)|sp|wsp|xzr|wzr)\b")


def regs_in(asm: str, arch: str) -> List[str]:
    text = asm.split("#")[0] if arch == "x86" else asm.split("//")[0]
    names = X86_REG.findall(text) if arch == "x86" else A64_REG.findall(text)
    out = []
    for n in names:
        if n in ("xzr", "wzr", "fs", "gs", "cs", "ds", "es", "ss", "riz", "eiz"):
            continue
        if n not in out:
            out.append(n)
    return out


def arch_of(name: str) -> str:
    return "x86" if "x86-64" in name or "i386" in name else "aarch64"


def is_call(asm: str) -> bool:
    return bool(re.match(r"\s*(call|callq|bl|blr)\b", asm))


def mem_access(asm: str, regs: Dict[str, int], pc: int, length: int, arch: str) -> Optional[Access]:
    """The memory an instruction reads or writes, from its operands and the
    register values before it runs. Common forms only; None when unsure."""
    if arch == "x86":
        return _x86_access(asm, regs, pc, length)
    return _a64_access(asm, regs)


_X86_MEM = re.compile(r"(?:%[a-z]s:)?(-?0x[0-9a-f]+|-?\d+)?\((%[a-z0-9]+)?(?:,(%[a-z0-9]+)(?:,(\d))?)?\)")
_X86_SIZE = {"b": 1, "w": 2, "l": 4, "q": 8}


def _x86_access(asm: str, regs: Dict[str, int], pc: int, length: int) -> Optional[Access]:
    text = asm.split("#")[0].strip()
    parts = text.split(None, 1)
    if len(parts) < 2:
        return None
    mnem, ops = parts
    if mnem.startswith(("lea", "nop", "call", "jmp", "j", "push", "pop", "ret", "endbr")):
        return None
    m = _X86_MEM.search(ops)
    if not m or "%fs:" in ops or "%gs:" in ops:
        return None
    disp = int(m.group(1), 0) if m.group(1) else 0
    base, index, scale = m.group(2), m.group(3), int(m.group(4) or 1)
    if base == "%rip":
        addr = pc + length + disp
    else:
        if base and base[1:] not in regs:
            return None
        addr = (regs.get(base[1:], 0) if base else 0) + disp
    if index:
        if index[1:] not in regs:
            return None
        addr += regs[index[1:]] * scale
    # the operand size: the mnemonic suffix, else a register operand's width
    size = 8
    if mnem[-1] in _X86_SIZE and mnem not in ("call", "sub", "add", "and", "shl", "sal", "imul", "mul", "div", "idiv", "cmovl", "cmovb", "cmovbe", "cmovle"):
        size = _X86_SIZE[mnem[-1]]
    if mnem.startswith(("movz", "movs")) and len(mnem) >= 6:
        size = _X86_SIZE.get(mnem[4], 8)
    else:
        r = re.search(r"%(r\w+|e\w+|[a-d][lhx]|[sd]il|[sb]pl|\w+d|\w+w|\w+b)\b", ops.replace(m.group(0), ""))
        if r:
            n = r.group(1)
            size = (8 if n.startswith("r") and not n.endswith(("d", "w", "b")) else
                    4 if n.startswith("e") or n.endswith("d") else
                    2 if n.endswith("w") or n in ("ax", "bx", "cx", "dx") else 1)
    store = ops.rstrip().endswith(m.group(0)) and not mnem.startswith(("cmp", "test", "ucomis", "comis", "bt"))
    return Access(addr & 0xFFFFFFFFFFFFFFFF, size, store)


_A64_MEM = re.compile(r"\[(\w+)(?:,\s*#?(-?(?:0x)?[0-9a-f]+))?(?:,\s*(\w+)(?:,\s*(lsl|sxtw|uxtw|sxtx)(?:\s*#(\d+))?)?)?\](!)?")


def _a64_access(asm: str, regs: Dict[str, int]) -> Optional[Access]:
    text = asm.split("//")[0].strip()
    parts = text.split(None, 1)
    if len(parts) < 2:
        return None
    mnem, ops = parts
    if not re.match(r"(ld|st)", mnem):
        return None
    m = _A64_MEM.search(ops)
    if not m:
        return None
    base, imm, index, ext, shift = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)
    if base not in regs:
        return None
    addr = regs[base]
    post_index = bool(re.search(r"\],\s*#", ops))
    if imm and not index:
        try:
            addr += int(imm, 0)
        except ValueError:
            return None
    if index:
        if index not in regs:
            return None
        v = regs[index]
        if index.startswith("w"):
            v &= 0xFFFFFFFF
            if ext == "sxtw" and v & 0x80000000:
                v -= 1 << 32
        addr += v << int(shift or 0)
    if post_index:
        addr = regs[base]
    first = ops.split(",")[0].strip()
    if mnem.endswith("b") or mnem in ("ldrsb", "ldursb"):
        size = 1
    elif mnem.endswith("h"):
        size = 2
    elif mnem in ("ldrsw", "ldursw"):
        size = 4
    else:
        size = 4 if first.startswith("w") else 8
    if mnem.startswith(("ldp", "stp")):
        size *= 2
    return Access(addr & 0xFFFFFFFFFFFFFFFF, size, mnem.startswith("st"))
