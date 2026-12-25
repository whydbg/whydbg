from whydbg import triage as t

SITE = lambda f, l: {"func": f, "file": f"src/{f}.c", "line": l}  # noqa: E731


def uaf_report(crash_func):
    return {
        "verdict": {"kind": "use-after-free", "text": "use-after-free: x"},
        "chain": [
            {"order": 1, "kind": "malloc", "seq": 1, "addr": "0x10", "size": 24, "site": SITE("mk", 5)},
            {"order": 2, "kind": "free", "seq": 2, "addr": "0x10", "site": SITE("drop", 9)},
            {"order": 3, "kind": "malloc", "seq": 3, "addr": "0x10", "size": 24, "site": SITE("str", 12)},
            {"order": 1e18, "kind": "crash", "signal": "SIGSEGV", "site": SITE(crash_func, 30)},
        ],
        "crash_site": SITE(crash_func, 30),
        "backtrace": [SITE(crash_func, 30), SITE("main", 50)],
        "bad_values": [{"value": "0x4847464544434241", "source": "program counter"}],
    }


def test_same_root_cause_through_different_paths():
    a, b = uaf_report("call"), uaf_report("report")
    assert t.root_cause(a) == t.root_cause(b) == ("use-after-free", "mk:mk.c:5", "drop:drop.c:9")
    assert t.stack_key(a) != t.stack_key(b)


def test_provenance_and_rating_pc_from_input():
    data = b"HXS\x18" + b"\x00" * 16 + b"ABCDEFGH" + b"C"
    prov = t.provenance(uaf_report("call"), data)
    assert prov[0].what == "program counter" and prov[0].offset == 20 and prov[0].length == 8
    assert t.rate(uaf_report("call"), prov)[0] == "EXPLOITABLE"


def test_find_in_input_low_bytes_and_zero_guard():
    assert t.find_in_input(b"..sessio..", 0x006f69737365730a) is None
    assert t.find_in_input(b"xxsessionxx", 0x2f6e6f6973736573) == (2, 7)
    assert t.find_in_input(b"\x00" * 64, 0x10) is None


def test_null_deref_is_unlikely():
    r = {"verdict": {"kind": "null-deref"}, "bad_values": []}
    assert t.rate(r, [])[0] == "UNLIKELY"
