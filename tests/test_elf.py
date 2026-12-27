"""ELF parser: segments, symbols, functions, GOT, .eh_frame, start scan."""
import os
import struct
import subprocess
import tempfile

import pytest

from whydbg import elf as elfmod

SRC = """
#include <stdio.h>
#include <stdlib.h>
static int helper(int x) { return x * 3; }
void greet(const char *n) { printf("hi %s\\n", n); }
int main(int argc, char **argv) {
    char *p = malloc(16);
    printf("%d\\n", helper(argc));
    greet(argv[0]);
    free(p);
    return 0;
}
"""


@pytest.fixture(scope="module")
def built():
    d = tempfile.mkdtemp()
    src = os.path.join(d, "t.c")
    with open(src, "w") as fh:
        fh.write(SRC)
    out = os.path.join(d, "t")
    try:
        subprocess.run(["gcc", "-g", "-O0", "-no-pie", "-o", out, src], check=True,
                       capture_output=True)
    except (subprocess.CalledProcessError, FileNotFoundError):
        subprocess.run(["gcc", "-g", "-O0", "-o", out, src], check=True, capture_output=True)
    stripped = out + "s"
    subprocess.run(["cp", out, stripped], check=True)
    subprocess.run(["strip", stripped], check=True)
    return out, stripped


def test_header_and_loads(built):
    e = elfmod.load(built[0])
    assert e is not None
    assert e.machine in (62, 183)  # x86-64 or aarch64
    assert e.loads
    assert any(f & 1 for _v, _m, _o, f in e.loads)  # an executable segment


def test_named_functions(built):
    e = elfmod.load(built[0])
    names = {f.name for f in e.functions() if f.name}
    assert {"main", "greet", "helper"} <= names
    for f in e.functions():
        if f.name in ("main", "greet", "helper"):
            assert f.end > f.start


def test_got_has_imports(built):
    e = elfmod.load(built[0])
    got = e.got()
    assert "malloc" in got and "free" in got
    assert all(isinstance(v, int) for v in got.values())


def test_function_at(built):
    e = elfmod.load(built[0])
    main = next(f for f in e.functions() if f.name == "main")
    assert e.function_at(main.start) is main
    assert e.function_at((main.start + main.end) // 2) is main


def test_stripped_still_finds_functions(built):
    e = elfmod.load(built[1])
    funcs = e.functions()
    # .eh_frame (or the start scan) still bounds the code, without names
    assert len(funcs) >= 3
    assert all(f.end > f.start for f in funcs)


def test_scan_starts_nonempty(built):
    e = elfmod.load(built[1])
    if not e.fde_ranges():  # only matters when .eh_frame is missing
        assert e.scan_starts()


def test_rejects_non_elf():
    assert elfmod.parse("x", b"not an elf file at all") is None
    assert elfmod.parse("x", b"\x7fELF\x01") is None  # 32-bit
