from whydbg import timeline as tl

F = {"pc": "0x401000", "func": "main", "file": "a.c", "line": 3}


def data():
    return {
        "heap": {"start": "0x1000", "end": "0x3000"},
        "events": [
            {"seq": 1, "kind": "malloc", "addr": "0x1010", "size": 24, "frames": [F]},
            {"seq": 2, "kind": "free", "addr": "0x1010", "size": None, "frames": [F]},
            {"seq": 3, "kind": "malloc", "addr": "0x1010", "size": 24, "frames": [F]},
        ],
        "explain": {
            "signal": {"name": "SIGSEGV"}, "crash_site": F, "crash_line": "u->f()",
            "rerun": {"writes": [
                {"after_seq": 3, "addr": "0x1020", "old": "0x0", "new": "0x4242", "site": F,
                 "via": "memcpy", "allocator": False},
                {"after_seq": 2, "addr": "0x1010", "old": "0x0", "new": "0x1", "site": F,
                 "via": "_int_free", "allocator": True},
            ]},
            "chain": [{"order": 1, "kind": "malloc"}, {"order": 3.5, "kind": "write"},
                      {"order": 1e18, "kind": "crash"}],
        },
    }


def test_steps_order_and_allocator_writes_dropped():
    steps = tl.build_steps(data())
    assert [s.kind for s in steps] == ["malloc", "free", "malloc", "write", "crash"]
    assert steps[3].addr == 0x1020 and steps[3].new == 0x4242


def test_state_over_time():
    steps = tl.build_steps(data())
    assert tl.state_at(steps, 0).blocks[0x1000].live
    assert not tl.state_at(steps, 1).blocks[0x1000].live
    snap = tl.state_at(steps, 4)
    assert snap.blocks[0x1000].live and snap.blocks[0x1000].seq == 3
    assert [s.kind for s in snap.blocks[0x1000].history] == ["malloc", "free", "malloc"]
    assert snap.crashed and len(snap.writes) == 1


def test_blocks_and_hit():
    steps = tl.build_steps(data())
    (b,) = tl.blocks(steps, data()["heap"])
    assert (b.addr, b.size, b.span) == (0x1000, 0x20, 24)
    assert b.hit(0x1020) and b.hit(0x1008) and not b.hit(0x1000) and not b.hit(0x1028)


def test_chain_orders():
    assert tl.chain_orders(data()) == {1, 3.5, tl.CRASH_ORDER}


def test_relevant_blocks_keeps_chain_and_neighbours():
    d = data()
    steps = tl.build_steps(d)
    extra = [tl.Block(0x2000 + 0x20 * k, 0x20, 24) for k in range(10)]
    blocks = tl.blocks(steps, d["heap"]) + extra
    d["explain"]["chain"] = [{"order": 1, "kind": "malloc", "addr": "0x2090"}]
    kept = [b.addr for b in tl.relevant_blocks(blocks, d, steps)]
    assert 0x2080 in kept and 0x2040 in kept and 0x20c0 in kept and 0x2120 not in kept


def test_hexdump_ascii():
    (row,) = tl.hexdump("4142430a", 0x10)
    assert row.startswith("10  41 42 43 0a") and row.endswith("ABC.")


def test_story_merges_bytewise_copy_and_labels_reuse():
    site = {"func": "f", "file": "a.c", "line": 3}
    chain = [
        {"order": 1, "kind": "malloc", "seq": 1, "addr": 0x10, "size": 8, "site": site},
        {"order": 2, "kind": "free", "seq": 2, "addr": 0x10, "site": site},
        {"order": 3, "kind": "malloc", "seq": 3, "addr": 0x10, "size": 8, "site": site},
        {"order": 3.5, "kind": "write", "addr": 0x10, "old": 0, "new": 0x41, "site": site, "via": "f"},
        {"order": 3.5, "kind": "write", "addr": 0x10, "old": 0x41, "new": 0x4141414141, "site": site, "via": "f"},
        {"order": 1e18, "kind": "crash", "signal": "SIGSEGV", "site": site},
    ]
    labels = [s["label"] for s in tl.story(chain)]
    assert labels == ["allocated", "freed", "reused", "wrote", "crashed"]
    assert tl.story(chain)[3]["new"] == 0x4141414141
    assert tl.value_str(0x2f6e6f6973736573) == '"session/"'
    assert tl.verdict_body({"kind": "use-after-free", "text": "use-after-free: `p` x"}) == "`p` x"


class _Ev:
    def __init__(self, thread):
        self.thread = thread


def test_race_note_fires_across_threads():
    note = tl.race_note([_Ev(1), _Ev(2)])
    assert "data race" in note and "#1" in note and "#2" in note


def test_race_note_silent_on_one_thread():
    assert tl.race_note([_Ev(1), _Ev(1)]) == ""
    assert tl.race_note([_Ev(0), _Ev(0)]) == ""  # unknown threads


def test_race_note_counts_crash_thread():
    # alloc and free on thread 2, but the crash is on thread 1 -> still a race
    assert "data race" in tl.race_note([_Ev(2), _Ev(2)], crash_thread=1)
    assert tl.race_note([_Ev(2), _Ev(2)], crash_thread=2) == ""
