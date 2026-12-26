# whydbg

> Ask your debugger why.

![whydbg explains a use-after-free, then browses the cause chain in the terminal view](docs/demo.gif)

whydbg explains **why** a C/C++ program crashed, not only where: it follows the cause
chain (allocate, free, overwrite, crash) back to the line that broke the memory. For a
fuzzer's crash directory, it groups the crashes by root cause and tells you which ones
an attacker can control.

**Status: initial model.** Linux, glibc, x86-64 and aarch64, C/C++.

## Install

```sh
sudo apt install gdb libc6-dbg        # Fedora: dnf install gdb glibc-debuginfo
pipx install git+https://github.com/whydbg/whydbg
whydbg prog.c                         # or: whydbg ./prog args... < input
```

whydbg runs your system GDB natively (ptrace and hardware watchpoints), which is what
keeps a full re-run under a second. It does not run under emulation: on a Mac, use a
Linux machine or VM of the binary's architecture.

## Triage a fuzzer's crashes

```
$ whydbg triage ./recparse crashes/

 whydbg triage  32 crashes  →  3 root causes   (top-3-frame stack hash: 5 buckets · 9s)

 #1 EXPLOITABLE use after free  14 crashes, 2 stacks
    cause  allocated at main (recparse.c:74), freed at main (recparse.c:79), used after reuse
    why    program counter comes from input bytes 28..35
    input  program counter ← input bytes 28..35  [94 d9 27 d7 89 18 c4 43]
    repro  crashes/id:000001,sig:00,src:000000,op:havoc

 #2 LIKELY      heap buffer overflow  12 crashes, 2 stacks
    cause  main (recparse.c:102) writes past the block from main (recparse.c:99)
    why    allocator metadata overwritten with input bytes
    input  value written at main (recparse.c:102) ← input bytes 36..43  [3f d4 a6 62 b7 e3 7d 62]
    repro  crashes/id:000017,sig:00,src:000000,op:havoc

 #3 UNLIKELY    null pointer dereference  6 crashes
    cause  at main (recparse.c:112)
    why    null pointer dereference
    repro  crashes/id:000026,sig:00,src:000000,op:havoc
```

(Real output: `examples/triage/recparse.c` with the corpus from `gen_crashes.py`.)

- **Groups by root cause, not by stack.** Fuzzers and crash triage tools bucket crashes
  by the top stack frames, so one bug reached through two paths becomes two buckets, and
  a heap overflow that crashes in `free()` sometimes and in `printf()` other times becomes
  more. whydbg groups by where the memory was allocated, freed and overwritten.
- **Finds your input in the crash.** It searches the input for the bytes that ended up
  in the program counter or in corrupted heap memory, and gives their offsets. That is
  the first thing an exploit needs, and the first thing a fix needs to reproduce.
- **Rates exploitability** from the bug class and that evidence: `EXPLOITABLE` (program
  counter from input), `LIKELY` (use after free, heap metadata overwritten with input,
  double free), `POSSIBLE`, `UNLIKELY` (null dereference).

Inputs are passed as a file (`@@`, the default) or on stdin (`--stdin`):
`whydbg triage ./target crashes/ -- -o /dev/null @@`. `--json` prints machine-readable
groups. Each input is run under GDB with heap tracking and watchpoints; `-j N` runs N at
a time (default: one per CPU).

## Explain one crash

```
$ whydbg prog.c

 ✖ USE AFTER FREE ──────────────────────────────────────────────── SIGSEGV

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

   t browse it (TUI)   r save HTML report   g GDB prompt   q quit
```

`whydbg prog.c` builds the file with debug info, runs it, and explains the crash. Inside
your own GDB, `run` then `why explain` does the same.

## How it finds the cause

1. **Memory model.** Every `malloc`/`calloc`/`realloc`/`free` is recorded with its call
   site, and the glibc heap is parsed (chunks, tcache, fastbins, unsorted/small/large bins).
   Each block's chunk header is checked against what malloc gave it. A small `LD_PRELOAD`
   shim (built once with your C compiler) logs the calls in the program's own memory and
   GDB reads the log when the program stops, so tracking runs at almost native speed:
   the MuJS case below makes 56,000 heap calls and is explained in 0.8 s, where stopping
   GDB at every call took over 15 minutes. Static or setuid programs fall back to
   breakpoints (`WHYDBG_SLOW_TRACKING=1` forces them).
2. **Crash triage.** whydbg takes the bad value from the crash (program counter, fault
   address, registers of the faulting instruction, invalid pointers on the crashing line)
   and searches the heap for where it is stored. It also looks at pointers in the crashing
   frame (locals, struct fields, C++ references) that point to freed or reused memory.
3. **Re-execution.** The program is run again from the start (GDB turns off ASLR, so heap
   addresses repeat) with watchpoints on those locations, from the allocation that owns
   them (or the function that owns a stack buffer). Every write is recorded with its
   source line and the pointers the writing function held.
4. **Verdict.** use-after-free, heap-overflow, double-free, invalid-free,
   stack-buffer-overflow, out-of-bounds (with the index that sent the pointer there),
   function pointer overwritten (control-flow hijack, also in stripped binaries),
   uninitialized memory (a field nobody set after malloc, proven by a watched
   re-run), stack exhaustion (with the recursion cycle), type confusion (a function's address
   read as data), null-deref (naming the NULL expression, e.g. `a->db->conn`), or
   unknown, with the cause chain in time order.

No preparation is needed: `run` as usual. When the program crashes, whydbg prints a
one-line verdict; `why explain` re-runs it with heap tracking if it was off.

### Real bugs

`scripts/check-realbugs.py` downloads the vulnerable releases, builds them with debug
info, runs the public proofs of concept and checks what whydbg says:

| Bug | whydbg says |
|---|---|
| **CVE-2021-3156** sudo "Baron Samedit" | heap overflow: `set_cmnd (sudoers.c:974)` wrote past the end of the 203-byte block from `set_cmnd (sudoers.c:960)` (through `to`) |
| **CVE-2020-24343** MuJS, garbage collector frees a running function | use after free: the block allocated at `addfunction (jscompile.c:107)`, read after `jsG_freefunction (jsgc.c:15)` freed it; free() had overwritten it with allocator metadata |
| **CVE-2014-6277** bash, Shellshock follow-up | uninitialized memory: `redirect->here_doc_eof` was never set after its block was allocated at `make_redirection (make_cmd.c:690)`; it held NULL when `copy_redirect (copy_cmd.c:129)` used it |
| **CVE-2016-4074** jq, deep nesting | stack exhaustion: unbounded recursion through `jv_dump_term`, 32,773 frames deep (recursive call at `jv_print.c:215`) |
| Lua 5.4.0 #11, getlocal negation overflow | out of bounds: `pos` is 32 GiB before the Lua stack; the offset is `n` = -2147483648 times 16 bytes |
| Lua 5.3.2 #1, metatable reads its own freed field | use after free: block from `setnodevector`, freed by `luaH_resize` |
| Lua 5.4.4 #9, deep nesting of coroutine.close | stack exhaustion: recursion through `luaB_close` … `callclosemethod`, 31,912 frames |
| Lua 5.2.2 #1 and 5.4.4 #4, Lua stack overflows | heap overflow past the block from `luaD_reallocstack` |
| Lua 5.2.3 #3, chunk with too many lines | out of bounds: `luai_ctype_` indexed with `token` = -1431367008, the low half of an address: an uninitialized integer |
| Lua 5.4.3 #9, stack still active when closing a state | type confusion: `ci->func` refers to the C function `luaB_error`, read as a Lua closure |

Of the 16 Lua bugs on [lua.org/bugs](https://www.lua.org/bugs.html) whose example
crashes a 64-bit build, whydbg names the right kind of bug for 13 and reports only the
null dereference a bug ends in for 3 (naming the NULL pointer). Every case, including
the misses, is in the script. The results are the same with the programs built at `-O2`.

```
$ whydbg ./sudoedit -s '\' AAAA…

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

`examples/` holds 25 buggy programs (C and C++, threads, a stripped binary, a small
key-value store where the bad write happens hundreds of heap events before the crash).
Each declares the expected verdict; `scripts/check-examples.py` checks them, and CI runs
them on x86-64 and aarch64 Linux.

| Target | Correct verdicts |
|---|---|
| aarch64 Linux (native GDB) | 28/28 |

These are programs written for the test; the real bugs above are the check that matters.

### Core dumps

`gdb ./prog core` then `why explain` works without re-running: it reads the heap through
glibc's symbols and reports what memory shows (a corrupted header and the block before it,
or the bad value inside the object a pointer refers to).

## GDB commands

| Command | What it does |
|---|---|
| `why track [on\|off\|clear]` | Record heap calls with call sites. Turn on before `run`. |
| `why explain [--json] [--no-rerun]` | Explain why the program crashed. |
| `why who-wrote <expr> [--json]` | Re-run and list every write to an address since it was allocated. |
| `why chunk <expr> [--json]` | Which chunk an address is in, who allocated and freed it. |
| `why graph <expr> [--json] [--depth=N]` | Objects reachable from a variable, dangling pointers marked. |
| `why heap [--json]` | Every chunk of the main heap, with free-bin labels and corruption checks. |
| `why summary [--json]` | Heap totals, free bins, biggest live allocation sites. |
| `why events [N]` | The last N heap events and allocator misuse. |
| `why tui [--no-rerun]` | Full-screen terminal view: cause chain, heap map over time, events. |
| `why hints [on\|off]` | One-line verdict printed when the program crashes (on by default). |
| `why report [path]` | Same view as a self-contained HTML file (or `.json` for `python -m whydbg.tui`). |

The `why` prefix does not clash with pwndbg or GEF, so they can be loaded together.

## MCP server for AI agents

Agents get answers instead of raw GDB commands: `debug_start`, `explain_crash`,
`who_wrote`, `heap_summary`, `object_graph`, `save_report`, `triage_crashes` (group a
crash directory by root cause), plus a `gdb_command` escape hatch.

```sh
pip install "whydbg[mcp]"
claude mcp add whydbg -- whydbg-mcp
```

## Use it in your own GDB

```sh
whydbg gdbinit >> ~/.gdbinit   # then: gdb ./prog, run, why explain
```

Install your distribution's libc debug symbols (`libc6-dbg` on Debian/Ubuntu)
so whydbg can read `main_arena`. Without them only tcache bins are labelled.

## Roadmap

- rr backend for the "why" engine (reverse-continue instead of re-execution).
- Benchmark: 20-30 bug programs, plain GDB MCP vs whydbg MCP (success rate, tool calls, tokens).
- ASan builds and optimized (-O2) code.

## Development

```sh
pytest -q                          # parser and triage unit tests, no GDB needed
python3 scripts/check-examples.py  # verdicts for examples/*.c
python3 scripts/check-triage.py    # recparse.c crash corpus lands in the right groups
```

Each file in `examples/` starts with `// expect: <verdict>` (and optionally
`// cflags: ...`). Adding a bug example is adding a test.

Working from macOS: `scripts/check-examples.sh` and `scripts/whydbg-docker` run the same
things in an arm64 Linux container (`docker/Dockerfile`).

## License

MIT
