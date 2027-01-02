![whydbg — ask your debugger why](https://raw.githubusercontent.com/whydbg/whydbg/main/docs/banner.png)

# whydbg

> **Ask your debugger why.**

A GDB plugin that tells you **why** a C/C++ program crashed, not only where. Load it next
to pwndbg or GEF (the `why` prefix does not clash): they show you the state, whydbg reads
it and names the bug.

```
Program received signal SIGABRT, Aborted.
✖ DOUBLE FREE  cleanup (double_free.c:19) frees `r->body` (0xaaaaaaac12a0) a second time; its chunk is already in tcache[0x20]
whydbg ▸ `why` explains · `why trace` re-runs to find the bad write · `why tui` browses it
```

For developers chasing a segfault, CTF players reading a heap, and security teams
triaging a crash.

![whydbg in GDB: a stripped CTF heap challenge on glibc 2.27](https://raw.githubusercontent.com/whydbg/whydbg/main/docs/demo.gif)

- **Automatic.** The moment your program crashes, whydbg names the bug — no command to
  remember, from a `why➤` prompt. `why hints line` shrinks it to one line, `why hints off`
  silences it; `why prompt off` keeps GDB's `(gdb)`.
- **Instant.** `why` reads the stopped process and changes nothing. `why trace` re-runs it
  only when you ask.
- **Works on what CTFs ship.** Stripped binaries, the challenge's own libc without symbols,
  glibc 2.23 to 2.39.
- **Names the primitive.** Tcache poisoning, a cyclic offset in the return address, what
  the next `malloc` returns, checksec, an exploitability rating.
- **Catches it live, suggests the fix.** `why guard` catches a use-after-free or overflow
  at the access on the unmodified binary — caught at the access, no rebuild, even when the
  bug never crashes; `why fix` turns the verdict into a candidate source patch.
- **Inside your setup.** A panel in pwndbg's and GEF's context view, ASan builds, core
  dumps and attached processes.

### How it compares

whydbg does not replace pwndbg, GEF, ASan or rr — it answers a question they leave to you.

| | whydbg | pwndbg / GEF | ASan | rr |
|---|:---:|:---:|:---:|:---:|
| Names the **bug class** on the crash | ✓ | ✗ shows state | ✓ if rebuilt with it | ✗ |
| Runs on the **unmodified** binary | ✓ | ✓ | ✗ recompile | ✓ |
| Instant, reads the stopped process | ✓ | ✓ | ✓ | needs a recording |
| Who **freed / overwrote** the memory | `why rewind` / `why trace` | ✗ | ✓ alloc/free stacks | ✓ reverse-exec |
| Catches a UAF / overflow **live**, before the crash | ✓ `why guard`, no rebuild | ✗ | ✓ if rebuilt with it | ✗ |
| Suggests a **fix** for the bug | ✓ `why fix` | ✗ | ✗ | ✗ |
| Root cause with **no re-run** | ✓ `why rewind` | ✗ | — | ✓ (full record first) |
| **Exploitability** rating | ✓ | partial | ✗ | ✗ |
| **Core dump** postmortem verdict | ✓ | view only | ✗ | ✗ |
| Drops into **your** GDB | ✓ add-on | is the setup | a compiler flag | a separate tool |

ASan is stronger when you can rebuild; rr is stronger for deep time-travel. whydbg is the
one that works on the crash in front of you, now, and says what the bug is.

**Status: early release (v0.1.4).** Linux, glibc, x86-64 and aarch64, C/C++.

**musl (Alpine):** whydbg loads and names the crash — null dereference, stack
overflow, a failed `assert()`, stack smashing — and `why trace` still works,
because it hooks `malloc`/`free` by name, not by allocator layout. The instant
heap introspection (chunk headers, free lists) is glibc-only; on musl `why`
says so and points you at `why trace`.

**Rust:** `why` recognises a Rust panic (which aborts via `SIGABRT`) and names it —
*index out of bounds* versus a general panic — instead of leaving you in the bare
`pthread_kill`/`abort` frames, and it adds no exploitability rating to a controlled
abort. Rust's own `thread '...' panicked at FILE:LINE` line still names the exact spot,
so whydbg points at it rather than guess from the (often truncated) abort stack. Where
whydbg earns its keep on Rust is the crash Rust can't explain for you — a real `SIGSEGV`
from `unsafe`/FFI or a raw pointer — which gets the same memory verdict as C.

## Install

```sh
sudo apt install gdb libc6-dbg          # Fedora: dnf install gdb glibc-debuginfo
pip install whydbg && whydbg install    # adds one load line to ~/.gdbinit
```

`whydbg install` only writes that line (`whydbg uninstall` removes it); `whydbg` by itself
prints it so you can add it yourself. Install into the Python your GDB uses — the system
Python for a distribution GDB — so GDB can import it (`pip install --user whydbg` usually
lands there). Or clone and `source` it, no pip:

```sh
git clone https://github.com/whydbg/whydbg ~/.whydbg
echo "source ~/.whydbg/src/whydbg/gdbinit.py" >> ~/.gdbinit
```

Works alongside pwndbg, GEF and peda: load it after them. Needs GDB with Python 3 (any
distribution GDB). The libc debug symbols help but are not required: without them whydbg
reads the glibc version from the libc file and finds `main_arena` in its data segment.

With pwndbg or GEF loaded, the verdict shows as a `whydbg` section of the context view on
every stop (pwndbg: `context-sections` gains `why`; GEF: an external context pane).

## Use

Run the program in GDB as usual. When it crashes, whydbg prints its verdict on its own.
Type `why` to see it again, or any command below for more. (With pwndbg or GEF loaded the
verdict shows in their context panel instead; `why hints line|off` changes the automatic
output.)

| Command | What it does | Cost |
|---|---|---|
| `why` | The verdict, with the evidence and the crashing line (printed automatically on a crash, and on loading a **core dump**). | Instant: reads the stopped process or core, changes nothing |
| `why fix` | A template hint for the bug class, with the real variable names filled in — reviewed, never applied. | Instant |
| `why is <expr>` | Reverse-executes to the writes that made `<expr>` what it is, newest first. | Needs `why record on` first |
| `why guard [on\|off]` | Catches a use-after-free or overflow live, at the bad access, before (or without) any crash — at the access, no rebuild. | Watchpoints; turn on, then `run` |
| `why cheat` | One-screen cheat sheet: the short GDB commands and the `why ...` family. | Instant |
| `why hints [full\|line\|off]` | How much whydbg prints by itself on a crash: the whole verdict (default), one line, or nothing. | Instant |
| `why prompt [auto\|on\|off]` | The `why➤` prompt: auto uses it only in plain GDB and leaves pwndbg's or GEF's prompt alone; on forces it; off keeps `(gdb)`. | Instant |
| `why trace` | Re-runs the program with heap tracking and watchpoints: where the memory was allocated, freed and overwritten, and which line wrote it. | Runs the program again from the start |
| `why record [on\|btrace\|off]` | Turn on execution history before the crash, so `why rewind` can reverse-execute to the bad write. `full` (default) is software, any architecture; `btrace` is hardware trace (Intel PT, x86). | Software record slows the program; btrace is cheap |
| `why rewind` | Reverse-executes the **same** recorded run to the writes that corrupted the crashed memory — set-up, the `free()`, the overwrite — newest first. No re-run, so it is exact even on nondeterministic bugs. | Needs `why record on` first |
| `why tui [--trace]` | Full-screen view: cause chain, heap map over time, events. | Instant, or a re-run with `--trace` |
| `why report [path] [--trace]` | The same view as a self-contained HTML file to share. | Same |
| `why heap`, `why chunk <expr>` | Chunks of the main heap with free-bin labels and header checks; which chunk an address is in. | Instant |
| `why graph <expr>` | Objects reachable from a variable, dangling pointers marked. | Instant |
| `why who-wrote <expr>` | Re-runs and lists every write to an address since it was allocated. | Re-run |
| `why track on`, `why events` | Record heap calls from the start of the next `run`, and list them. | Slows the program |
| `why func [--trace] [--c]` | The crashing function as it ran: each line with the values it produced and what each pointer was. `--trace` records the whole call. | Instant, or a re-run |
| `why struct <expr>` | A heap object's layout, recovered from the running program, as a C declaration. | Instant |
| `why export ida\|binja\|ghidra\|json [path]` | What whydbg learned, as a script for your disassembler: verdict, cause chain, executed code, struct types. | Instant |
| `why exploit [path] [--c]` | A pwntools exploit draft from the crash: checksec, the cyclic offset or the poisoned free list, the winning request. | Instant |
| `why diff [run args]` | Why this input crashed and another did not: where the two runs' control flow and values first differed. | Two re-runs |
| `why taint <expr>` / `why taint --input [N]` | Follow data: where a value came from, or where an input byte reached. | Instant, or a re-run |
| `why ask [question]` | Hands the crash to Claude Code or Codex, which can run GDB commands in this session. | An agent call |
| `why hints off` | Do not print the verdict on a crash. | |

Add `--json` to `why`, `why trace`, `why heap`, `why chunk` and `why graph` for scripts.

Short aliases for the ones you type most: `wx` explain · `wt` trace · `wr` rewind ·
`wrec` record · `wh` heap · `wc` chunk · `we` events · `wk` track · `wf` func ·
`ws` struct · `wa` ask · `wu` tui · `wg` graph. whydbg also adds one-word names for the
inspection commands GDB only offers behind `info ` — `regs`, `locals`, `args`, `maps` —
so `info registers` / `i r` keep working for anyone who prefers them. `why cheat` prints a
one-screen sheet of all of it. whydbg skips any name already taken, so it never clobbers a
GDB, pwndbg, GEF or your own command.

### Instant: `why`

`why` looks only at the stopped process: registers, the faulting instruction, locals
and struct fields, glibc's chunk headers and free lists. It never re-runs or modifies the
program, so the addresses you see are the ones pwndbg and your exploit see. It also prints
the arguments and locals where the crash is — rendered the way `print` would, so a
`std::string` reads as its text and a vector as its elements — so you rarely reach for `p`.
A stripped binary still gets a verdict (from registers and memory), with a note on how to
get file:line and locals back.

```
(gdb) why
 ✖ USE AFTER FREE ─────────────────────────────────────────────────── SIGSEGV

   list in main (free_list_loop.c:28) points into the 24-byte block at
   0xaaaaaaac1320, which is free (in tcache[0x20]), and free_list (free_list_loop.c:20)
   used it.

   ▶ 20 │         free(n);
```

From memory alone it names: use-after-free (a pointer into a chunk that is in a free
list), heap overflow (a corrupted chunk header and the block before it), double and
invalid free (and which pointer), null dereference (which expression is NULL, e.g.
`a->db->conn`), stack overflow past the canary, stack exhaustion (the recursion cycle),
a function pointer overwritten (also in stripped binaries), out-of-bounds indexes, a
function's address used as data (type confusion), a failed `assert()`, an integer
divide-by-zero, and a Rust panic. When freed memory was already handed
out again, memory alone cannot tell use-after-free from an overflow: `why` says the
object is corrupted, and `why trace` finds out which.

### Traced: `why trace`

```
(gdb) why trace
 ✖ USE AFTER FREE ─────────────────────────────────────────────────── SIGSEGV

   favorite points to memory allocated at add (prog.c:25), moved away by realloc at
   add (prog.c:25), then reallocated at log_line (prog.c:35), overwritten with
   0x6320646e612064 "d and c" at log_line (prog.c:36), and used at main (prog.c:50)

   ▶ 50 │     favorite->use(favorite);

   How it got here
   ● allocated  realloc(24) → 0xaaaaaaac12a0   add       prog.c:25   #1
   ● wrote      0xaaaaaaaa09d8 → block+0x10    add       prog.c:31
   ● moved      realloc(0xaaaaaaac12a0)        add       prog.c:25   #3
   ┆   3 more heap events
   ● reused     malloc(24) → 0xaaaaaaac12a0    log_line  prog.c:35   #7
   ● wrote      "d and c" → block+0x10         log_line  prog.c:36
   ✖ crashed    SIGSEGV                        main      prog.c:50
```

`why trace` runs the program again (GDB disables ASLR, so heap addresses repeat), records
every heap call with its call site, and puts watchpoints on the corrupted memory from the
allocation that owns it. It also proves uninitialized reads: a field nobody wrote after
`malloc`. The program must behave the same on the second run (same input).

### Rewound: `why record` + `why rewind`

`why trace` re-runs the program, and it has to give up when the second run does
not crash the same way — a race, a timestamp, an address from the environment.
`why rewind` never re-runs. Turn on execution history before the crash, and it
walks the **same** run backwards to every write that touched the memory the
crash fell over — newest first.

![why record then why rewind: the free site from one recorded run, no re-run](https://raw.githubusercontent.com/whydbg/whydbg/main/docs/rewind.gif)

```
(gdb) break main
(gdb) run
(gdb) why record on
whydbg: recording (full). Let it crash, then `why rewind`.
(gdb) continue
...
Program received signal SIGBUS
(gdb) why rewind
Rewind  the writes to the crashed memory, from the recorded run — newest first, no re-run

   0xaaaaaaac12a0  (a pointer the crash used)
     wrote  write_note (uaf.c:36) via __memcpy_generic  set to 0x4141414141414141
     wrote  logout (uaf.c:31) via tcache_put            set to 0x41414141414141c1
     wrote  login (uaf.c:24) via __memcpy_generic       set to 0x6563696c61
```

Read it bottom-up: the block was set up at `login`, **freed at `logout:31`**
(glibc's `tcache_put` is the `free()`), then written again at `write_note:36`
after it was already gone. That is the use-after-free, in the order it
happened, from one recorded run. Because it is the real run and not a re-run,
it is exact even when the bug is nondeterministic — the gap `why trace` leaves.

`why record on` uses GDB's software record (every architecture). On x86 with
Intel PT, `why record btrace` uses hardware trace instead: far cheaper, same
rewind. Software record single-steps, so it can be slow and, on a glibc abort
(`free(): double free detected`), GDB's own recorder is fragile — whydbg stops
at the abort so the history survives and GDB does not.

With history on you can also ask about **any value, not just the crash**:

```
(gdb) why is p
 Why is `p` = 0x0?  the writes that set it, newest first, from the recorded run
    wrote  advance (conn.c:3)  set to 0x0
    wrote  main (conn.c:6)     set to 0x7fff…ba8
```

`why is <expr>` takes any lvalue (`why is len`, `why is node->count`, `why is
*slot`) and reverse-executes to the writes that produced it — root-causing a
value the way you would ask a colleague. (`why <expr>` works too; use the `is`
form for a one-letter name like `p`, which GDB would otherwise read as an
abbreviated subcommand.)

### Guarded: `why guard` — catch the access without a rebuild

![why guard catches a non-crashing use-after-free live, then why fix suggests the patch](https://raw.githubusercontent.com/whydbg/whydbg/main/docs/guard.gif)

ASan catches a use-after-free or overflow at the access, not at a later crash —
but it needs you to recompile. `why guard` catches it at the access too, on the
binary you already have — within a few hardware watchpoints (see below):

```
(gdb) why guard on
(gdb) run

 ✖ USE AFTER FREE ─────────────────────── guard · caught live, before the crash
   the program just touched 0x5555...2a0, inside a 32-byte block that it had
   already freed; the block was allocated at main (conn.c:6) and freed at
   main (conn.c:9). This is a use-after-free, caught at the access.
   the access: main (conn.c:10)
   ▶ 10 │     c->close(c);
```

It reuses the `malloc`/`free` hooks: on each `free` it puts a hardware
watchpoint on the freed block, and on each `malloc` one on the bytes just past
it. The instant the program reads or writes there, GDB stops and whydbg names
the block's allocate and free sites — before the eventual crash, or when there
would never be one. Allocator and libc accesses (free writing its freelist,
malloc reusing the chunk) pass through, so a stop is a real bug.

Turn it on before `run` (or at any breakpoint) — a use-after-free that reads
still-mapped memory never raises a signal, so the guard, not a crash, is what
catches it.

A hardware watchpoint covers 8 bytes and there are only a few, so the guard
spends them covering the *whole* of the most recently freed block (a
use-after-free at any offset is caught, not just the first field) plus the
8-byte redzone past each live block (where a linear overflow lands first),
evicting older freed blocks to make room. No recompile, no special allocator.

**Going wider: `why guard preload`.** Hardware watchpoints are scarce, so
`why guard on` covers a rolling window. To cover *every* allocation, `why guard
preload` arms an LD_PRELOAD guard-page allocator (shipped as C, compiled on
demand): each block gets its own guard page, and freed blocks are quarantined.
A one-byte overflow or a use-after-free at any offset then faults at the access,
and whydbg names it — on the unmodified binary, no rebuild:

![why guard preload catches a heap overflow at the access on an unmodified binary, no rebuild](https://raw.githubusercontent.com/whydbg/whydbg/main/docs/whyguard.gif)

It is page-granular (Electric Fence style): memory-heavy and slow, and it
catches past-the-end overflow and use-after-free, not intra-object writes or
underflow at ASan's byte-level redzone granularity. Because each block keeps the
malloc ABI alignment (≥ 16 bytes, so SSE/NEON aligned stores are safe), up to 15
bytes of slack can sit between the block's end and the guard page, so the very
smallest overruns may not fault. It is a debugging aid for the crash in front of
you, not a reason to skip rebuilding with ASan when you can. `why guard preload
off` restores the normal allocator.

### Suggested: `why fix`

```
(gdb) why fix
 ⚒ CANDIDATE FIX ──────── review before applying · whydbg edits no files
   guard `e` before it is dereferenced
   at lookup.c:22 (main)
   + if (e == NULL)
   +     return;   /* or handle the missing value */
```

`why fix` turns the verdict into a candidate source change keyed to the bug
class — guard a NULL pointer, null a freed one, bound a write, validate an
assertion — with the real variable names read from the frame. It is a template
hint to review, not a computed or guaranteed patch: whydbg prints it and never
edits a file.

## Ask Claude Code or Codex

With `claude` or `codex` installed and logged in, `why ask` hands the crash to the
agent without leaving GDB. The agent gets whydbg's report and the backtrace. It reads the
sources in the working directory and runs GDB commands in this live session itself:

```
(gdb) why ask is this exploitable, and what do I overwrite next?
whydbg ▸ asking Claude Code · read-only GDB access · Ctrl-C stops
   ▸ gdb: why heap
   ▸ gdb: x/8gx 0x5555555592a0
   ▸ read heapnote.c
   ...the agent's answer...
(gdb) why ask and with a 0x40 chunk?          # follows up in the same conversation
```

- **Read-only by default.** The agent may inspect: `x`, `p`, `info`, `bt`, `why`, and
  pwndbg's and GEF's commands. While each command runs, GDB's observer settings refuse
  memory and register writes and calls into the program. `run`, `continue`, `set` and
  `why trace` are refused.
- `why ask --write ...` also lets it run, step, set breakpoints and change memory. Shell
  and Python commands are never passed through.
- `--agent claude|codex` (or `$WHYDBG_AGENT`) picks the agent; otherwise `claude` is used,
  then `codex`. `--new` starts a new conversation.
- What is sent: your question, whydbg's report, the backtrace, and whatever the agent reads
  through GDB and from the sources. It goes to that agent's provider, under your own login.

How it works: the agent runs as a child process. It reaches GDB through a `gdb-cmd`
script in a private temporary directory, which drops request files that GDB serves
while it waits. GDB runs no server and no threads.

## What IDA and Binary Ninja can't: the code as it ran

A disassembler is static: it shows what a function *could* do. whydbg is inside the
process, so it shows what it *did* on the way to the crash.

![why func --trace then why struct on a stripped binary](https://raw.githubusercontent.com/whydbg/whydbg/main/docs/func.gif)

**`why func`** — the crashing function with the runtime values filled in. With source it
is the source; stripped, it is the disassembly, with function bounds from `.eh_frame` (or,
where that is missing, from call targets and prologues). `--trace` re-runs and records the
whole call: how often each line ran, which branches were taken, the memory each instruction
touched, and what every pointer was — which heap block, from which allocation site, freed
or not.

```
(gdb) why func --trace
 why func  sub_c24  hn+0xc24‥0xd28  bounds from call targets and prologues (stripped)
 call 1 of 1 · 176 instructions · crashed (SIGSEGV)
   +c4c     ×7    add x0, x0, #0xdd8      x0 = 0xaaaaaaaa0dd8 "1 add / 2 delete / 3 edit / 4 show"
   +c74     ×7    b.ne 0xaaaaaaaa0cb8    taken 3/7
 ▶ +c88     ×4    bl 0xaaaaaaaa0940 <malloc@plt>   returned 0xaaaaaaad1010 heap block (576 B)  ✖ SIGSEGV
   +c9c     ×3    str x2, [x0, x1, lsl #3]   [0xaaaaaaab2028 (hn)] ← 0xaaaaaaad22a0 heap block (40 B from hn+0xc8c)
```

**`why struct <ptr>`** — a heap object's layout, recovered from the running program, no
debug info needed. The blocks from one allocation site are instances of one type; each
8-byte slot is classified from what they hold. After `why func --trace`, the instructions
that read and wrote each field are listed too.

```
struct obj_870 {  /* 48 bytes; 3 live block(s) allocated at sd+0x870 */
    char text_0[16];           // +0x00 · "apple", "pear"
    struct obj_870 *next_10;   // +0x10 · 0x…2a0 (same type) · read at sd+0x95c
    void (*fn_18)();           // +0x18 · <sd+0x818> · written at sd+0x978 · read at sd+0x98c
    unsigned long n_20;        // +0x20 · 3, 1
    char *s_28;                // +0x28 · "many", "few"
};
```

**`why export ida|binja|ghidra`** — puts all of it into your disassembler: the verdict and
the cause chain as comments, every executed instruction highlighted with its hit count and
values, and the recovered struct types. The script rebases itself to wherever the tool
loaded the binary, so it works at any base. (`why export json` for your own tooling.)

**`why exploit`** — a pwntools draft from what the crash already shows: checksec and what
it allows, the cyclic offset to the saved return address, or the poisoned free list and the
`malloc` request that returns a chosen address. A starting point with the gaps marked
`# TODO`, not a finished exploit. `why func --c` and `why exploit --c` hand the draft to
Claude Code or Codex to finish and test.

**`why diff`** — why one input crashes and another does not. It records the crashing
function on both runs and compares them: where control flow first split, which lines ran in
only one run, and the values that differed. The second input is whatever you would type
after `run` (`why diff < good.txt`).

![why diff: a crashing input next to a surviving one](https://raw.githubusercontent.com/whydbg/whydbg/main/docs/diff.gif)

```
(gdb) run < crash.txt
(gdb) why diff < good.txt
 why diff  main
 A (this crash): 46 insns, crashed (SIGSEGV)   ·   B (other input): 137 insns, returned
 ▸ first diverged at diff_demo.c:19: A → line 19, B → line 14
 ...
 ≠ 19 │ int sum = head->v + head->next->v;   A×5 B×7  0x…2b0 heap block  vs  0x…3a0 heap block
   20 │ printf("sum=%d\n", sum);             B only
```

**`why taint`** — follow data both ways. Backward, `why taint <expr>` tells where a value
or a piece of memory last came from (the writing instruction, the allocation, whether it is
attacker-controlled, what it points to) and everywhere the same bytes sit. Forward,
`why taint --input` maps each register, the program counter and the crash's values back to
the offset in the input they came from; `why taint --input N` searches memory for the
input's bytes at offset N and names every place they reached.

```
(gdb) why taint --input 39
 why taint --input  75 bytes from stdin (< poison.txt)
 searching memory for input bytes [39:47] = b'AAAAAAAA'
   0x…1058  tcache_perthread_struct+0x48      # the input landed in the tcache freelist
   0x…1287  heap block+0x27 (4096 B)
```

## For CTF players

A typical heap challenge: a note manager whose `delete` keeps the freed pointer.
`examples/ctf/heapnote.c`, built stripped and run on glibc 2.27 (Ubuntu 18.04's), with
input that overwrites a freed note's tcache link through `edit`:

```
(gdb) run < poison.txt
(gdb) why
 ✖ MEMORY CORRUPTION ──────────────────────────────────────────────── SIGSEGV · from memory
   free-list corruption: tcache[0x30]'s head is 0x4141414141414141 "AAAAAAAA", not a heap
   chunk: the free-list link of a freed chunk was overwritten (a write after free, or an
   overflow into it), malloc handed that chunk out and took the forged link as the next
   block (tcache poisoning); malloc crashed following it.
   Exploitability  EXPLOITABLE  a free list was overwritten: malloc() will return an address of your choice
   ▸ tcache[0x30] is poisoned: its head is 0x4141414141414141 (unmapped), not a heap
     chunk; the next malloc(0x19–0x28) returns that address
   signature a9f98305c3e0 · PIE on · NX on · canary on · RELRO full · glibc 2.27

(gdb) why trace
 ✖ USE AFTER FREE ──────────────────────────────────────────────────────── SIGSEGV · traced
   heapnote+0xbf8 (0xaaaaaaaa0bf8) wrote 0x4141414141414141 "AAAAAAAA" into the block at
   0xaaaaaaad22a0 (allocated at heapnote+0xc8c) after it was freed at heapnote+0xcd8, over
   its free-list link (tcache poisoning): malloc then handed out the block and took the
   forged link as the next one; crashed at heapnote+0xc8c
   How it got here
   ● allocated  malloc(40) → 0xaaaaaaad22a0     heapnote+0xc8c  0xaaaaaaaa0c8c   #3
   ● freed      free(0xaaaaaaad22a0)            heapnote+0xcd8  0xaaaaaaaa0cd8   #5
   ● wrote      "AAAAAAAA" → block+0x0          heapnote+0xbf8  0xaaaaaaaa0bf8
   ● reused     malloc(40) → 0xaaaaaaad22a0     heapnote+0xc8c  0xaaaaaaaa0c8c   #6
   ✖ crashed    SIGSEGV                         heapnote+0xc8c  0xaaaaaaaa0c8c
```

Code without symbols is named `binary+offset`, the offset Ghidra and IDA show for a PIE.
What whydbg reads without any symbols:

- **glibc 2.23 to 2.39**: tcache (from 2.26, both count layouts), safe-linking (2.32),
  fastbins and the arena. `main_arena` is found by its shape when libc has no symbols.
- **Poisoned free lists**: a tcache or fastbin link that is not a heap chunk, a chunk
  linked twice, the request size that returns the forged address, and which block's
  overflow wrote the link.
- **Overwritten return addresses**: a return to non-code is matched against de Bruijn
  patterns (pwntools `cyclic`, `cyclic -n 8`, Metasploit) to give the offset, and the
  start of the input run on the stack.
- **Stack smashing on old glibc**, where the unwinder gives up: the caller is recovered
  from the stack, along with glibc's abort message (`__abort_msg`).
- **checksec** from the ELF (PIE, NX, canary, RELRO, FORTIFY) and an exploitability rating:
  EXPLOITABLE, LIKELY, POSSIBLE or UNLIKELY.

`scripts/check-glibc.sh` builds the examples and the challenge inside Ubuntu 16.04, 18.04,
20.04 and 22.04 and runs them against those libcs, stripped of symbols.

## For security teams

- **Exploitability and dedup.** Every report carries a rating with the facts behind it
  (controlled bytes, PC control, a write primitive) and a crash `signature`: a hash of the
  verdict kind, the cause sites and the top program frames. Two inputs that hit the same
  bug get the same signature.
- **ASan builds.** Built with `-fsanitize=address`, the program stops in GDB when ASan
  reports, and `why` turns the report into a verdict with the variable, the allocation and
  free sites, and the crashing line, instead of a stack dump to read.
- **Core dumps.** `gdb ./prog core` then `why`: the heap and the free lists as they were.
- **Attached processes.** `gdb -p PID`: `why` works on a crash; `why trace` before the crash
  starts tracking from that point, since a running service cannot be restarted.
- **Machine-readable.** `why --json` for a pipeline.

## How it finds the cause

1. **Memory model.** The glibc heap is parsed (chunks, tcache, fastbins, unsorted, small
   and large bins) and each chunk header is checked. With `why trace`, every
   `malloc`/`calloc`/`realloc`/`free` is also recorded with its call site.
2. **The bad value.** whydbg takes the bad value from the crash (program counter, fault
   address, registers of the faulting instruction, invalid pointers on the crashing line)
   and searches the heap for where it is stored. It also looks at pointers in the crashing
   frame (locals, struct fields, C++ references) that point to freed or reused memory.
3. **Re-execution** (`why trace` only). The program is run again from the start (GDB turns off ASLR, so heap
   addresses repeat) with watchpoints on those locations, from the allocation that owns
   them (or the function that owns a stack buffer). Every write is recorded with its
   source line and the pointers the writing function held.
4. **Verdict.** use-after-free, heap-overflow, double-free, invalid-free,
   stack-buffer-overflow, out-of-bounds (with the index that sent the pointer there),
   function pointer overwritten (control-flow hijack, also in stripped binaries),
   uninitialized memory (a field nobody set after malloc, proven by a watched
   re-run), stack exhaustion (with the recursion cycle), type confusion (a function's address
   read as data), null-deref (naming the NULL expression, e.g. `a->db->conn`), a failed
   `assert()` (with the condition), an integer divide-by-zero, a Rust panic (index out of
   bounds vs a general panic), or unknown, with the cause chain in time order.

### Real bugs

`scripts/check-realbugs.py` downloads the vulnerable releases, builds them with debug
info, runs the public proofs of concept and checks what `why trace` says — or the
instant `why` for sudo and MuJS, the two cases marked below (MuJS's 56,000 heap calls
make a traced re-run take minutes; sudo's top-chunk corruption does not reproduce under
heap tracking on the CI runners, so the check reads the instant verdict from memory):

![whydbg names the right bug class on 71 of 78 real-crash datapoints, across x86-64 and aarch64 at -O0 and -O2, with no unexpected failures](https://raw.githubusercontent.com/whydbg/whydbg/main/docs/realbugs.png)

Across x86-64 and aarch64 at `-O0` and `-O2`, whydbg names the right bug class on
71 of 78 crash datapoints and never fails unexpectedly; the few misses are the known
ones below, built into the script. Regenerate the chart with
`python3 scripts/check-realbugs.py | python3 scripts/bench-chart.py > docs/realbugs.svg`.

| Bug | whydbg says |
|---|---|
| **CVE-2021-3156** sudo "Baron Samedit" | heap overflow (instant `why`): `set_cmnd (sudoers.c:974)` wrote past the end of the 203-byte block from `set_cmnd (sudoers.c:960)` (through `to`) |
| **CVE-2020-24343** MuJS, garbage collector frees a running function | use after free (instant `why`, 0.5 s): `FT` in `jsR_run (jsrun.c:1378)` points into a 136-byte block that is in tcache[0x90] |
| **CVE-2014-6277** bash, Shellshock follow-up | uninitialized memory: `redirect->here_doc_eof` was never set after its block was allocated at `make_redirection (make_cmd.c:690)`; it held NULL when `copy_redirect (copy_cmd.c:129)` used it |
| **CVE-2016-4074** jq, deep nesting | stack exhaustion: unbounded recursion through `jv_dump_term`, 32,773 frames deep (recursive call at `jv_print.c:215`) |
| Lua 5.4.0 #11, getlocal negation overflow | out of bounds: `pos` is 32 GiB before the Lua stack; the offset is `n` = -2147483648 times 16 bytes |
| Lua 5.3.2 #1, metatable reads its own freed field | use after free: block from `setnodevector`, freed by `luaH_resize` |
| Lua 5.4.4 #9, deep nesting of coroutine.close | stack exhaustion: recursion through `luaB_close` … `callclosemethod`, 31,912 frames |
| Lua 5.2.2 #1 and 5.4.4 #4, Lua stack overflows | heap overflow past the block from `luaD_reallocstack` |
| Lua 5.2.3 #3, chunk with too many lines | out of bounds: `luai_ctype_` indexed with `token` = -1431367008, the low half of an address: an uninitialized integer |
| Lua 5.4.4 #11, corrupted binary file | out of bounds: the loop runs `f->upvalues[i]` for `i` < 1, but `f->sizeupvalues` = 0; the count is never checked against the size |
| Lua 5.4.3 #11, finalizer with an invalid stack | out of bounds: `p->upvalues[uv]` with `uv` = 0, outside the check `uv < p->sizeupvalues` (= 0) on the same line — an assert the build compiled out |
| Lua 5.4.3 #9, stack still active when closing a state | type confusion (aarch64): `ci->func` refers to the C function `luaB_error`, read as a Lua closure — on x86-64 the crash surfaces as the null-deref it ends in, and the type-confusion root needs `why ask` (a known miss, in the script) |

Of the 16 Lua bugs on [lua.org/bugs](https://www.lua.org/bugs.html) whose example
crashes a 64-bit build, whydbg names the right kind of bug for 15 on the canonical
aarch64 `-O0` build and reports only the null dereference the last one ends in (naming
the NULL pointer). The answer is not the same on every target: the architecture and the
optimisation level change where a crash lands and what it surfaces as. At `-O2` the
optimiser deletes some bounds checks, so a few crashes surface as the plain null
dereference they end in (whydbg names that) and one over-long-chunk case stops crashing;
on x86-64 a couple of cases (5.4.3 #9, 5.2.3 #3) surface differently or without an
out-of-bounds signature. The script records the expected result per architecture and
build, CI runs both `-O0` and `-O2`, and those per-target differences are exactly the 7
known misses in the 71-of-78 total above. Every case, including the misses, is in the
script.

```
(gdb) run -s '\' AAAA…
(gdb) why

 ✖ HEAP BUFFER OVERFLOW ─────────────────────────────────────────── SIGABRT

   set_cmnd (sudoers.c:974) wrote past the end of the 203-byte block from
   set_cmnd (sudoers.c:960) (through to) into the next chunk's header
   (0xaaaaaaaeefe8, now 0x15041); glibc then aborted: "malloc(): corrupted top size"

   the bad write: set_cmnd (sudoers.c:974)
     972 │     if (from[0] == '\\' && !isspace((unsigned char)from[1]))
     973 │         from++;
   ▶ 974 │     *to++ = *from++;
   crashed later in sudo_getgrouplist2_v1 (getgrouplist.c:94)
```

### Accuracy on the examples

`examples/` holds 32 buggy programs (C and C++, threads, a stripped binary, a small
key-value store where the bad write happens hundreds of heap events before the crash).
Each declares the expected verdict; `scripts/check-examples.py` checks them, and CI runs
them on x86-64 and aarch64 Linux.

| | Correct verdicts (aarch64 Linux) |
|---|---|
| `why` (instant) | 32/32 |
| `why trace` | 32/32 |
| ASan build, `why` | 32/32 |
| Stripped (`strip`), `why` | 29/32 |
| glibc 2.23 / 2.27 / 2.31 / 2.35, stripped libc, `why` | same verdicts; `scripts/check-glibc.sh` |
| CTF challenge, stripped, each glibc above | `why` and `why trace` both correct |

These are programs written for the test; the real bugs above are the check that matters.

`why trace` puts one breakpoint on each allocator return site instead of a temporary one
per call: 40,000 heap calls take about 16 seconds, and MuJS bug 5 traces in under two
minutes.

### Limits

- glibc malloc only: jemalloc, tcmalloc, musl and custom pool allocators are not read.
- C++: heap verdicts work for `new`/`delete`; STL internals (iterator invalidation,
  `std::string` SSO buffers) are reported as the underlying memory bug, not by name.
- Heavily optimized code (-O2 and above) loses variables; verdicts fall back to addresses.
- `why trace`, `why func --trace`, `why diff` and backward `why taint` re-run the program: a
  crash that depends on timing or randomness may not happen again. Run `why track on` before
  `run` to record the first run.
- `why struct` and `why export` recover layouts and names from one run; they are the memory's
  evidence, not a guarantee. `why exploit` writes a draft, not a working exploit.

### Core dumps and CI

`gdb ./prog core` then `why` works the same way, with or without libc symbols: it reports
what memory shows (a poisoned free list, a corrupted header and the block before it, or the
bad value inside the object a pointer refers to), with the exploitability rating.

For a one-liner — triaging a crash from CI or production — `scripts/whydbg-core` loads the
plugin, runs `why` in batch and exits with GDB's status (non-zero if it crashed, so a CI
step fails loudly):

```
whydbg-core ./prog core          # post-mortem on a core dump
whydbg-core --run ./prog args    # run it, and explain if it crashes
```

It is a thin wrapper, not a separate tool: it only spells the GDB command for you —
`gdb -q -batch -x src/whydbg/gdbinit.py -ex why ./prog core`.

## Roadmap

- rr backend for `why trace` (reverse-continue instead of re-execution), which also
  removes the nondeterminism limit.
- jemalloc and musl's mallocng.
- STL-aware verdicts (iterator invalidation by name).

## Development

```sh
pytest -q                                      # parser, ELF and decoder unit tests, no GDB needed
python3 scripts/check-examples.py              # instant verdicts for examples/
WHYDBG_MODE=trace python3 scripts/check-examples.py   # traced verdicts
WHYDBG_ASAN=1 python3 scripts/check-examples.py       # ASan builds
WHYDBG_STRIP=1 python3 scripts/check-examples.py      # stripped binaries
scripts/check-glibc.sh                         # glibc 2.23-2.35 and the CTF challenge (Docker)
scripts/check-musl.sh                          # musl libc on Alpine (Docker)
scripts/check-rust.sh                          # Rust panic verdicts (Docker)
python3 scripts/check-realbugs.py              # real CVEs (downloads and builds them)
```

Integration smoke tests that need GDB live under `tests/integration/` (`guard_smoke.sh`,
`expr_smoke.sh`, `fix_smoke.sh`).

Each file in `examples/` starts with `// expect: <verdict>` (the `why trace` verdict),
optionally `// instant: <verdict>` when memory alone says less, and `// cflags: ...`.
Adding a bug example is adding a test.

Working from macOS: `scripts/check-examples.sh` and `scripts/whydbg-docker ./prog` run the
same things in an arm64 Linux container (`docker/Dockerfile`).

## Contributing

A crash whydbg gets wrong is the most useful report. See [CONTRIBUTING.md](CONTRIBUTING.md)
and the "Wrong or missing verdict" issue template.

## License

MIT
