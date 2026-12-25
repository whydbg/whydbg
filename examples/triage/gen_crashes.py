#!/usr/bin/env python3
"""Write a fuzzer-style crash corpus for recparse.c (deterministic).

Each input reaches one of the three bugs, with random filler records and
random payload bytes, through different paths (C or R, F or exit), the way
a fuzzer's crash directory looks."""
import os
import random
import sys

out = sys.argv[1] if len(sys.argv) > 1 else "crashes"
os.makedirs(out, exist_ok=True)
rng = random.Random(1234)


def junk() -> bytes:
    recs = []
    for _ in range(rng.randrange(0, 4)):
        recs.append(rng.choice([b"G" + rng.choice([b"m", b"l"]),
                                b"S" + bytes([4]) + bytes(rng.randrange(97, 123) for _ in range(4))]))
    return b"".join(recs)


def rand(n: int) -> bytes:
    return bytes(rng.randrange(1, 256) for _ in range(n))


cases = []
for k in range(14):  # use after free: freed handler reused by a 24-byte string
    data = rand(16) + rand(8)
    cases.append(junk() + b"H" + junk() + b"X" + b"S" + bytes([24]) + data + rng.choice([b"C", b"R"]))
for k in range(12):  # heap overflow into the owner record's header
    # bytes 24..31 land on the owner chunk's size field
    data = rand(24) + rand(8) + rand(rng.randrange(0, 8))
    tail = rng.choice([b"F", b""])
    cases.append(junk() + b"N" + bytes([len(data)]) + data + junk() + tail)
for k in range(6):  # null dereference
    cases.append(junk() + b"G" + bytes([rng.choice(b"xyzq")]))

expected = ["use-after-free"] * 14 + ["heap-overflow"] * 12 + ["null-deref"] * 6
with open(os.path.join(out, ".expected"), "w") as fh:
    for k, kind in enumerate(expected):
        fh.write(f"id:{k:06d},sig:00,src:000000,op:havoc {kind}\n")
for k, data in enumerate(cases):
    with open(os.path.join(out, f"id:{k:06d},sig:00,src:000000,op:havoc"), "wb") as fh:
        fh.write(data)
print(f"wrote {len(cases)} inputs to {out}/")
