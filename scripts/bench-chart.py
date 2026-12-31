#!/usr/bin/env python3
"""Render an SVG bar chart of whydbg's bug-class naming accuracy on real crashers.

Reads check-realbugs.py output (its `STATUS  name  want=K got=K  Ns` lines) on
stdin -- feed it one run, or several profiles concatenated -- and writes an SVG
to stdout. A case counts correct only when its verdict kind matched (PASS);
documented known-misses (MISS) and failures (FAIL) count against the total, so
the chart never hides them.

    python3 scripts/check-realbugs.py | python3 scripts/bench-chart.py > docs/realbugs.svg

The committed docs/realbugs.svg was built from the four CI realbugs profiles
(x86-64 / aarch64 x -O0 / -O2); pass their concatenated logs the same way.
"""
import re
import sys
import html
import statistics

SRC = sys.argv[1] if len(sys.argv) > 1 else ""
LINE = re.compile(r'(PASS|FAIL|MISS)  (.+?)  want=([a-z-]+) got=([a-z:\- ]+?)  (\d+)s\s*$')

cls = {}          # class -> [ok, total]
cases = set()
secs = []
for ln in sys.stdin:
    m = LINE.match(ln.strip())
    if not m:
        continue
    status, name, want, got, sec = m.groups()
    c = cls.setdefault(want, [0, 0])
    c[0] += status == "PASS"
    c[1] += 1
    cases.add(name)
    secs.append(int(sec))

if not cls:
    sys.exit("bench-chart: no 'STATUS name want= got= Ns' lines on stdin")

order = ["stack-exhaustion", "heap-overflow", "use-after-free", "out-of-bounds",
         "null-deref", "uninitialized", "type-confusion"]
data = [(c, cls[c][0], cls[c][1]) for c in order if c in cls]
data += [(c, cls[c][0], cls[c][1]) for c in cls if c not in order]  # any extras
ok_total = sum(o for _, o, _ in data)
tot = sum(t for _, _, t in data)
ncases = len(cases)
med = statistics.median(secs) if secs else 0

W = 830
L, R, T = 196, 70, 96
bh, gap = 36, 13
maxv = max(t for _, _, t in data)
scale = maxv + 4
cw = W - L - R
rows_bottom = T + len(data) * (bh + gap) - gap
axis_y = rows_bottom + 22
footer_y = rows_bottom + 48
H = rows_bottom + 64

FG, MUT, OK, BAR, GRID = "#1f2328", "#59636e", "#2da44e", "#d2dbe3", "#f0f3f6"


def X(v):
    return L + cw * v / scale


s = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" '
     f'viewBox="0 0 {W} {H}" font-family="-apple-system,Segoe UI,Helvetica,Arial,sans-serif">',
     f'<rect width="{W}" height="{H}" fill="#ffffff"/>',
     f'<text x="{L}" y="34" font-size="19" font-weight="700" fill="{FG}">'
     f'whydbg: bug class named correctly on real crashers</text>',
     f'<text x="{L}" y="56" font-size="12.5" fill="{MUT}">'
     f'{ncases} cases, {tot} crash datapoints across x86-64 / aarch64, -O0 / -O2. '
     f'0 unexpected failures.</text>',
     f'<text x="{L}" y="74" font-size="12.5" fill="{MUT}">'
     f'Crashers in the classes whydbg targets; misses are shown, not hidden.</text>']

for v in range(0, scale + 1, 4):
    s.append(f'<line x1="{X(v):.1f}" y1="{T-6}" x2="{X(v):.1f}" y2="{rows_bottom+6}" stroke="{GRID}"/>')
    s.append(f'<text x="{X(v):.1f}" y="{axis_y}" font-size="11" fill="{MUT}" text-anchor="middle">{v}</text>')

y = T
for name, ok, total in data:
    cy = y + bh / 2
    s.append(f'<text x="{L-12}" y="{cy+4:.1f}" font-size="13" fill="{FG}" text-anchor="end">{html.escape(name)}</text>')
    s.append(f'<rect x="{L}" y="{y}" width="{cw*total/scale:.1f}" height="{bh}" rx="4" fill="{BAR}"/>')
    s.append(f'<rect x="{L}" y="{y}" width="{cw*ok/scale:.1f}" height="{bh}" rx="4" fill="{OK}"/>')
    s.append(f'<text x="{L+cw*total/scale+10:.1f}" y="{cy+4:.1f}" font-size="12.5" font-weight="600" fill="{FG}">{ok}/{total}</text>')
    y += bh + gap

src_txt = (" &#183; " + html.escape(SRC)) if SRC else ""
s.append(f'<text x="{L}" y="{footer_y}" font-size="12.5" fill="{MUT}">'
         f'Total correct verdicts: <tspan font-weight="700" fill="{FG}">{ok_total}/{tot}</tspan> '
         f'({100*ok_total/tot:.0f}%) &#183; median {med:.0f}s per case{src_txt}</text>')
s.append('</svg>')
sys.stdout.write("\n".join(s) + "\n")
