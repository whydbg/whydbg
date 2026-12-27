from whydbg.tracker import Frame, Tracker

F = [Frame(0x401000, "main", "a.c", 10)]


def test_history_shows_reuse_after_free():
    t = Tracker()
    t.on_alloc("malloc", 0x1000, 24, F)
    t.on_free(0x1000, F)
    t.on_alloc("malloc", 0x1000, 24, F)
    hist = t.history(0x1008)
    assert [a.alloc.seq for a in hist] == [1, 3]
    assert not hist[0].live and hist[0].free.seq == 2
    assert hist[1].live
    assert t.current(0x1008) is hist[1]


def test_double_free_anomaly():
    t = Tracker()
    t.on_alloc("malloc", 0x1000, 16, F)
    t.on_free(0x1000, F)
    t.on_free(0x1000, F)
    assert [a["kind"] for a in t.anomalies] == ["double-free"]
    assert t.anomalies[0]["related"] == [1, 2]


def test_free_null_ignored():
    t = Tracker()
    t.on_free(0, F)
    assert t.anomalies == []


def test_out_of_range_not_in_history():
    t = Tracker()
    t.on_alloc("malloc", 0x1000, 16, F)
    assert t.history(0x1010) == []


def test_chunk_contains_covers_header():
    t = Tracker()
    t.on_alloc("malloc", 0x1010, 24, F)
    a = t.allocations[0]
    assert a.chunk_size == 0x20
    assert a.chunk_contains(0x1008) and not a.contains(0x1008)
    assert not a.chunk_contains(0x1000)  # prev_size: previous block's data
    assert a.chunk_contains(0x1020)      # last 8 user bytes overlap the next prev_size
    assert not a.chunk_contains(0x1028)


def test_events_record_thread():
    t = Tracker()
    t.on_alloc("malloc", 0x1000, 24, F, thread=1)
    t.on_free(0x1000, F, thread=2)
    assert t.events[0].thread == 1
    assert t.events[1].thread == 2
    assert t.events[0].to_dict()["thread"] == 1
