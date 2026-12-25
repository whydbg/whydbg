"""Full-screen terminal viewer: cause chain, heap map over time, events.

Inside GDB:  why tui
Standalone:  python -m whydbg.tui report.json   (from `why report report.json`)

Keys: <-/-> or h/l step   n/p next/prev cause-chain step   Home/End or g/G
      Tab  move between the timeline and the heap map (pick a block)
      a    all blocks / only the ones in the cause chain
      space play/pause    q quit
"""

from __future__ import annotations

import curses
import os
import json
import sys
import textwrap
from typing import List, Optional

from whydbg import timeline as tl

MIN_W, MIN_H = 80, 24

# color pair ids
C_LIVE, C_FREED, C_NEVER, C_HIT, C_RED, C_DIM, C_ACCENT, C_SEL, C_GREEN, C_YELLOW, C_MAGENTA = range(1, 12)


def _init_colors() -> None:
    if not curses.has_colors():
        return
    curses.start_color()
    try:
        curses.use_default_colors()
        bg = -1
    except curses.error:
        bg = curses.COLOR_BLACK
    curses.init_pair(C_LIVE, curses.COLOR_BLACK, curses.COLOR_GREEN)
    curses.init_pair(C_FREED, curses.COLOR_BLACK, curses.COLOR_YELLOW)
    curses.init_pair(C_NEVER, curses.COLOR_WHITE, curses.COLOR_BLACK)
    curses.init_pair(C_HIT, curses.COLOR_WHITE, curses.COLOR_RED)
    curses.init_pair(C_RED, curses.COLOR_RED, bg)
    curses.init_pair(C_DIM, curses.COLOR_BLUE if curses.COLORS < 16 else 8, bg)
    curses.init_pair(C_ACCENT, curses.COLOR_CYAN, bg)
    curses.init_pair(C_SEL, curses.COLOR_BLACK, curses.COLOR_CYAN)
    curses.init_pair(C_GREEN, curses.COLOR_GREEN, bg)
    curses.init_pair(C_YELLOW, curses.COLOR_YELLOW, bg)
    curses.init_pair(C_MAGENTA, curses.COLOR_MAGENTA, bg)


def _cp(n: int) -> int:
    return curses.color_pair(n) if curses.has_colors() else 0


class Viewer:
    def __init__(self, data: dict):
        self.data = data
        self.steps = tl.build_steps(data)
        self.chain = tl.chain_orders(data)
        self.all_blocks = tl.blocks(self.steps, data.get("heap"))
        self.focus_blocks = tl.relevant_blocks(self.all_blocks, data, self.steps)
        self.show_all = len(self.all_blocks) <= 24
        self.i = max(len(self.steps) - 1, 0)
        self.playing = False
        self.focus = "time"  # or "heap"
        self.sel = 0  # selected block index when focus == "heap"

    @property
    def blocks(self) -> List[tl.Block]:
        return self.all_blocks if self.show_all else self.focus_blocks

    # ------------------------------------------------------------ drawing

    def put(self, win, y: int, x: int, text: str, attr: int = 0) -> None:
        h, w = win.getmaxyx()
        if y < 0 or y >= h or x >= w:
            return
        text = text[: max(w - x - (1 if y == h - 1 else 0), 0)]
        try:
            win.addstr(y, x, text, attr)
        except curses.error:
            pass

    def rule(self, win, y: int, title: str, right: str = "") -> None:
        _, w = win.getmaxyx()
        self.put(win, y, 0, "─" * (w - 1), _cp(C_DIM))
        self.put(win, y, 2, f" {title} ", curses.A_BOLD)
        if right:
            self.put(win, y, w - len(right) - 4, f" {right} ", _cp(C_DIM))

    def draw(self, win) -> None:
        win.erase()
        h, w = win.getmaxyx()
        if w < MIN_W or h < MIN_H:
            self.put(win, 0, 0, f"whydbg tui needs at least {MIN_W}x{MIN_H} (now {w}x{h}). q quits.")
            win.refresh()
            return
        ex = self.data.get("explain")
        cur = self.steps[self.i] if self.steps else None

        # header: verdict badge, program, signal
        x = 1
        if ex:
            bad = ex["verdict"]["kind"] != "unknown"
            badge = f" {'✖' if bad else '?'} {tl.KIND_TITLE.get(ex['verdict']['kind'], ex['verdict']['kind']).upper()} "
            self.put(win, 0, x, badge, _cp(C_HIT if bad else C_FREED) | curses.A_BOLD)
            x += len(badge) + 2
        self.put(win, 0, x, "whydbg", curses.A_BOLD)
        self.put(win, 0, x + 7, os.path.basename(self.data.get("program") or ""), _cp(C_DIM))
        if ex:
            site = ex.get("crash_site") or {}
            tag = f"{ex['signal']['name']} in {tl.site_str(site)}"
            self.put(win, 0, w - len(tag) - 2, tag, _cp(C_RED))

        # verdict and the crashing line
        y = 1
        self.rule(win, y, "Why")
        y += 1
        text = tl.verdict_body(ex["verdict"]) if ex else \
            "Not stopped at a crash: showing recorded heap activity."
        for line in textwrap.wrap(text, w - 4)[:3]:
            self.put(win, y, 2, line)
            y += 1
        line = (ex or {}).get("crash_line")
        if line and (ex.get("crash_site") or {}).get("line"):
            n = str(ex["crash_site"]["line"])
            self.put(win, y, 2, "▶ ", _cp(C_RED) | curses.A_BOLD)
            self.put(win, y, 4, n, _cp(C_RED) | curses.A_BOLD)
            self.put(win, y, 5 + len(n), "│", _cp(C_DIM))
            self.put(win, y, 7 + len(n), line.strip(), curses.A_BOLD)
            y += 1

        # cause chain
        self.rule(win, y, "Cause chain", "n/p jump")
        y += 1
        y = self.draw_chain(win, y, w, cur)

        # heap map
        shown = "all blocks" if self.show_all else f"{len(self.blocks)} of {len(self.all_blocks)} blocks"
        title = "Heap  ◀ Tab ▶" if self.focus == "heap" else "Heap"
        self.rule(win, y, title, f"{shown} (a)  step {self.i + 1}/{len(self.steps)}")
        y += 1
        snap = tl.state_at(self.steps, self.i)
        y = self.draw_heap(win, y, w, snap, cur)

        # timeline
        self.rule(win, y, "Timeline", "←/→ step  space play")
        y += 1
        self.draw_timeline(win, y, w)
        y += 2
        if cur:
            self.put(win, y, 2, cur.describe(), (_cp(C_RED) if cur.kind in ("write", "crash") else 0))
        y += 1

        # events + detail
        bottom = h - 1
        if bottom - y >= 3:
            half = w // 2
            self.rule(win, y, "Events")
            self.put(win, y, 11, " ● cause chain · grey: after the cursor ", _cp(C_DIM))
            self.put(win, y, half, "┬", _cp(C_DIM))
            self.put(win, y, half + 2, " Detail ", curses.A_BOLD)
            y += 1
            self.draw_events(win, y, bottom, half - 1)
            for yy in range(y, bottom):
                self.put(win, yy, half, "│", _cp(C_DIM))
            self.draw_detail(win, y, bottom, half + 2, w - half - 3, snap, cur)

        keys = (" ←/→ pick block  Tab timeline  a all blocks  q quit " if self.focus == "heap" else
                " ←/→ step  n/p chain  Tab heap map  a all blocks  space play  q quit ")
        self.put(win, h - 1, 0, keys.ljust(w - 1), _cp(C_SEL))
        win.refresh()

    def draw_chain(self, win, y: int, w: int, cur: Optional[tl.Step]) -> int:
        ex = self.data.get("explain")
        if not ex or not ex.get("chain"):
            self.put(win, y, 2, "(no crash analyzed)", _cp(C_DIM))
            return y + 2
        x = 2
        colors = {"allocated": C_GREEN, "reused": C_MAGENTA, "freed": C_YELLOW,
                  "moved": C_YELLOW, "wrote": C_ACCENT, "crashed": C_RED}
        for k, s in enumerate(tl.story(ex["chain"])):
            order = tl.CRASH_ORDER if s["kind"] == "crash" else s["order"]
            if s["kind"] == "write":
                label = f"wrote {tl.value_str(tl.num(s.get('new')))}"
            elif s["kind"] == "crash":
                label = f"crashed {s.get('signal') or ''}"
            else:
                size = f" {s['size']}B" if s.get("size") is not None else ""
                label = f"{s['label']}{size}" + (f" #{s['seq']}" if s.get("seq") is not None else "")
            label = ("● " if s["kind"] != "crash" else "✖ ") + label
            where = "  " + tl.site_str(s.get("site"))
            cell = max(len(label), len(where))
            if k:
                if x + 3 + cell > w - 2:
                    y += 3
                    x = 2
                else:
                    self.put(win, y, x, " ─ ", _cp(C_DIM))
                    x += 3
            on = cur is not None and cur.order == order
            attr = _cp(colors.get(s["label"], C_RED)) | curses.A_BOLD | (curses.A_REVERSE if on else 0)
            self.put(win, y, x, label.ljust(cell), attr)
            self.put(win, y + 1, x, where.ljust(cell), _cp(C_DIM) | (curses.A_REVERSE if on else 0))
            x += cell
        return y + 3

    def draw_heap(self, win, y: int, w: int, snap: tl.Snapshot, cur: Optional[tl.Step]) -> int:
        if not self.blocks:
            self.put(win, y, 2, "(no tracked heap blocks)", _cp(C_DIM))
            return y + 2
        cur_chunk = tl.chunk_of(cur.addr, cur.size) if cur and cur.addr and cur.kind != "write" else None
        x, rows = 2, 0
        self.sel = min(self.sel, len(self.blocks) - 1)
        for k, b in enumerate(self.blocks):
            bw = tl.block_width(b)
            if x + bw > w - 2:
                y += 3
                rows += 1
                x = 2
                if rows >= 3:
                    self.put(win, y, 2, "… more blocks", _cp(C_DIM))
                    return y + 1
            s = snap.blocks.get(b.addr)
            hit = any(b.hit(wr.addr) for wr in snap.writes if wr.addr is not None)
            if hit:
                pair = C_HIT
            elif s is None:
                pair = C_NEVER
            else:
                pair = C_LIVE if s.live else C_FREED
            label = (f"#{s.seq} " if s else "") + f"{b.size:#x}"
            attr = _cp(pair) | (curses.A_BOLD | curses.A_UNDERLINE if b.addr == cur_chunk else 0)
            if self.focus == "heap" and k == self.sel:
                attr |= curses.A_REVERSE | curses.A_BOLD
            if s is None and not curses.has_colors():
                attr |= curses.A_DIM
            self.put(win, y, x, f" {label}".ljust(bw - 1)[: bw - 1], attr)
            mark = "▲" if self.focus == "heap" and k == self.sel else ""
            self.put(win, y + 1, x, (mark + f"{b.addr & 0xfffff:05x}")[: bw - 1],
                     _cp(C_ACCENT) if mark else _cp(C_DIM))
            x += bw
        y += 2
        legend = [("allocated", C_LIVE), ("freed", C_FREED), ("culprit write", C_HIT), ("not yet", C_NEVER)]
        x = 2
        for name, pair in legend:
            self.put(win, y, x, "  ", _cp(pair))
            self.put(win, y, x + 3, name, _cp(C_DIM))
            x += len(name) + 6
        return y + 1

    def draw_timeline(self, win, y: int, w: int) -> None:
        n = len(self.steps)
        if not n:
            return
        width = w - 6
        self.put(win, y, 2, "─" * width, _cp(C_DIM))
        for k, s in enumerate(self.steps):
            x = 2 + (round(k * (width - 1) / (n - 1)) if n > 1 else 0)
            mark = "✖" if s.kind == "crash" else "◆" if s.kind == "write" else "●"
            color = C_RED if s.order in self.chain else C_DIM
            self.put(win, y, x, mark, _cp(color) | (curses.A_BOLD if s.order in self.chain else 0))
        x = 2 + (round(self.i * (width - 1) / (n - 1)) if n > 1 else 0)
        self.put(win, y + 1, x, "▲", _cp(C_ACCENT) | curses.A_BOLD)

    def draw_events(self, win, y: int, bottom: int, width: int) -> None:
        rows = bottom - y
        start = min(max(self.i - rows // 2, 0), max(len(self.steps) - rows, 0))
        for k in range(start, min(start + rows, len(self.steps))):
            s = self.steps[k]
            in_chain = s.order in self.chain
            mark = "●" if in_chain else " "
            text = f"{mark}{k + 1:>4} {s.label():<30} {tl.site_str(s.site)}"
            if k == self.i:
                attr = _cp(C_SEL)
            elif in_chain:  # cause-chain steps stay visible, even after the cursor
                attr = _cp(C_RED) | (curses.A_BOLD if k < self.i else 0)
            elif k > self.i:
                attr = _cp(C_DIM)
            else:
                attr = 0
            self.put(win, y + k - start, 1, text.ljust(width)[:width], attr)

    def draw_detail(self, win, y: int, bottom: int, x: int, width: int,
                    snap: tl.Snapshot, cur: Optional[tl.Step]) -> None:
        lines: List[tuple] = []
        ex = self.data.get("explain")
        if cur and cur.kind == "crash" and ex and self.focus != "heap":
            msg = ex["signal"]["name"] + (f": {ex['abort_message']}" if ex.get("abort_message") else "")
            lines.append((msg, _cp(C_RED)))
            if ex.get("crash_line"):
                lines.append((ex["crash_line"], 0))
            lines.append(("", 0))
            lines.append(("pointers in the crashing frame:", curses.A_BOLD))
            for p in ex.get("pointers", []):
                v = tl.num(p["value"])
                bad = p["status"] in ("dangling", "reused") and p["used_at_crash"]
                lines.append((f"  {p['name']} = {v:#x}  [{p['status']}]"
                              + ("  used here" if p["used_at_crash"] else ""),
                              _cp(C_RED) if bad else 0))
            lines.append(("", 0))
            lines.append(("backtrace:", curses.A_BOLD))
            for k, f in enumerate(ex.get("backtrace", [])[:6]):
                lines.append((f"  #{k} {tl.site_str(f)}", 0))
        elif (self.focus == "heap" and self.blocks) or (cur and cur.addr):
            if self.focus == "heap" and self.blocks:
                blk = self.blocks[self.sel]
                target = blk.addr + 16
            else:
                target = cur.addr
                blk = next((b for b in self.all_blocks
                            if b.hit(target) or b.addr == tl.chunk_of(target, 0)), None)
            lines.append((f"address {target:#x}", curses.A_BOLD))
            if blk:
                state = snap.blocks.get(blk.addr)
                lines.append((f"chunk {blk.addr:#x}  size {blk.size:#x}  "
                              f"{'allocated' if state and state.live else 'freed' if state else 'not allocated'}",
                              0))
                lines.append(("", 0))
                lines.append(("history of this chunk:", curses.A_BOLD))
                for s in self.steps[: self.i + 1]:
                    if s.addr is None:
                        continue
                    touches = (s.kind == "write" and blk.hit(s.addr)) or \
                              (s.kind != "write" and tl.chunk_of(s.addr, s.size) == blk.addr)
                    if touches:
                        color = (_cp(C_RED) if s.kind == "write" else
                                 _cp(C_YELLOW) if s.is_free else _cp(C_GREEN))
                        lines.append((f"  {s.label():<28} {tl.site_str(s.site)}", color))
                dump = (self.data.get("contents") or {}).get(hex(blk.addr))
                if dump:
                    lines.append(("", 0))
                    lines.append(("contents at the crash:", curses.A_BOLD))
                    for row in tl.hexdump(dump, blk.addr + 16, 16 if width >= 80 else 8):
                        lines.append(("  " + row, 0))
            else:
                lines.append(("outside the tracked main heap", _cp(C_DIM)))
        for k, (text, attr) in enumerate(lines[: bottom - y]):
            self.put(win, y + k, x, text[:width], attr)

    # ------------------------------------------------------------ input

    def jump_chain(self, direction: int) -> None:
        idx = [k for k, s in enumerate(self.steps) if s.order in self.chain]
        if not idx:
            return
        if direction > 0:
            nxt = [k for k in idx if k > self.i]
            self.i = nxt[0] if nxt else idx[-1]
        else:
            prv = [k for k in idx if k < self.i]
            self.i = prv[-1] if prv else idx[0]

    def run(self, win) -> None:
        curses.curs_set(0)
        _init_colors()
        win.keypad(True)
        last = len(self.steps) - 1
        while True:
            self.draw(win)
            win.timeout(600 if self.playing else -1)
            ch = win.getch()
            if ch == -1:  # play tick
                if self.i >= last:
                    self.playing = False
                else:
                    self.i += 1
                continue
            if ch == ord("q"):  # not ESC: it starts arrow-key sequences
                return
            if ch == 9:  # Tab
                self.focus = "heap" if self.focus == "time" else "time"
            elif ch == ord("a"):
                self.show_all = not self.show_all
                self.sel = 0
            elif self.focus == "heap" and ch in (curses.KEY_RIGHT, ord("l")):
                self.sel = min(self.sel + 1, len(self.blocks) - 1)
            elif self.focus == "heap" and ch in (curses.KEY_LEFT, ord("h")):
                self.sel = max(self.sel - 1, 0)
            elif ch in (curses.KEY_RIGHT, ord("l")):
                self.i = min(self.i + 1, last)
            elif ch in (curses.KEY_LEFT, ord("h")):
                self.i = max(self.i - 1, 0)
            elif ch in (curses.KEY_HOME, ord("g")):
                self.i = 0
            elif ch in (curses.KEY_END, ord("G")):
                self.i = last
            elif ch == ord("n"):
                self.jump_chain(1)
            elif ch == ord("p"):
                self.jump_chain(-1)
            elif ch == ord(" "):
                if self.i >= last:
                    self.i = 0
                self.playing = not self.playing


def show(data: dict) -> None:
    viewer = Viewer(data)
    curses.wrapper(viewer.run)


def main(argv: Optional[List[str]] = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print("usage: python -m whydbg.tui report.json   (write it with `why report report.json`)")
        return 2
    with open(argv[0]) as fh:
        show(json.load(fh))
    return 0


if __name__ == "__main__":
    sys.exit(main())
