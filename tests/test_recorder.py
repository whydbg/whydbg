"""Instruction decoding in the recorder, with no GDB (pure functions)."""
from whydbg import decode as rc


def test_arch_detection():
    assert rc.arch_of("i386:x86-64") == "x86"
    assert rc.arch_of("aarch64") == "aarch64"


def test_regs_in_x86():
    assert rc.regs_in("mov %rax,(%rbx)", "x86") == ["rax", "rbx"]
    assert "rip" in rc.regs_in("lea 0x2(%rip),%rax", "x86")


def test_regs_in_aarch64():
    assert rc.regs_in("ldr x0, [x1, #8]", "aarch64") == ["x0", "x1"]
    assert "xzr" not in rc.regs_in("mov x0, xzr", "aarch64")


def test_is_call():
    assert rc.is_call("call 0x1234")
    assert rc.is_call("  bl 0xaaaa")
    assert rc.is_call("blr x1")
    assert not rc.is_call("mov %rax,%rbx")
    assert not rc.is_call("b.ne 0x10")


def test_x86_mem_read():
    regs = {"rbx": 0x1000}
    a = rc.mem_access("mov 0x8(%rbx),%rax", regs, 0x400000, 4, "x86")
    assert a is not None and a.addr == 0x1008 and not a.store


def test_x86_mem_write():
    regs = {"rbx": 0x2000}
    a = rc.mem_access("mov %rax,(%rbx)", regs, 0, 3, "x86")
    assert a is not None and a.addr == 0x2000 and a.store


def test_x86_rip_relative():
    a = rc.mem_access("mov 0x10(%rip),%rax", {}, 0x1000, 7, "x86")
    assert a is not None and a.addr == 0x1000 + 7 + 0x10


def test_aarch64_mem():
    regs = {"x1": 0x5000}
    a = rc.mem_access("ldr x0, [x1, #16]", regs, 0, 4, "aarch64")
    assert a is not None and a.addr == 0x5010 and not a.store
    w = rc.mem_access("str x0, [x1]", regs, 0, 4, "aarch64")
    assert w is not None and w.store and w.addr == 0x5000


def test_aarch64_indexed():
    regs = {"x0": 0x100, "x1": 2}
    a = rc.mem_access("ldr x0, [x0, x1, lsl #3]", regs, 0, 4, "aarch64")
    assert a is not None and a.addr == 0x100 + (2 << 3)


def test_no_access_for_arith():
    assert rc.mem_access("add %rax,%rbx", {}, 0, 3, "x86") is None
    assert rc.mem_access("mov x0, x1", {}, 0, 4, "aarch64") is None
