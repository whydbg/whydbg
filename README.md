# whydbg

> Ask your debugger why.

whydbg explains **why** a C/C++ program crashed, not only where: it follows the cause
chain (allocate, free, overwrite, crash) back to the line that broke the memory. For a
fuzzer's crash directory, it groups the crashes by root cause and tells you which ones
an attacker can control.

**Status: initial model.** Linux, glibc, x86-64 and aarch64, C/C++. Works on macOS
through Docker.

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
groups. Each input is run under GDB with heap tracking and watchpoints, in parallel.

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
   Each block's chunk header is checked against what malloc gave it.
2. **Crash triage.** whydbg takes the bad value from the crash (program counter, fault
   address, registers of the faulting instruction, invalid pointers on the crashing line)
   and searches the heap for where it is stored. It also looks at pointers in the crashing
   frame (locals, struct fields, C++ references) that point to freed or reused memory.
3. **Re-execution.** The program is run again from the start (GDB turns off ASLR, so heap
   addresses repeat) with watchpoints on those locations, from the allocation that owns
   them (or the function that owns a stack buffer). Every write is recorded with its
   source line and the pointers the writing function held.
4. **Verdict.** use-after-free, heap-overflow, double-free, invalid-free,
   stack-buffer-overflow, null-deref, or unknown, with the cause chain in time order.

No preparation is needed: `run` as usual. When the program crashes, whydbg prints a
one-line verdict; `why explain` re-runs it with heap tracking if it was off.

### Accuracy

`examples/` holds 23 buggy programs (C and C++, threads, a small key-value store where
the bad write happens hundreds of heap events before the crash). Each declares the
expected verdict; `scripts/check-examples.sh` checks them.

| Target | Correct verdicts |
|---|---|
| aarch64 Linux (native GDB) | 23/23 |
| x86-64 Linux under qemu-user (on Apple Silicon) | 23/23 |

These are programs written for the test, not a sample of real-world bugs.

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
| `why run [args]` | Same as `run`; for x86-64 binaries in an arm64 container it runs them under qemu-user. |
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

On macOS, run it in the Linux dev container:

```sh
docker build -t whydbg-dev docker
claude mcp add whydbg -- docker run -i --rm --cap-add=SYS_PTRACE \
  --security-opt seccomp=unconfined -v "$PWD":/work whydbg-dev /opt/venv/bin/python -m whydbg.mcp_server
```

## Try it

```sh
scripts/demo-uaf.sh          # builds examples/uaf.c, runs it under GDB in Docker
scripts/check-examples.sh    # every example in examples/ must get its expected verdict
```

## On macOS

whydbg needs Linux and glibc. On a Mac, `scripts/whydbg-docker` runs GDB + whydbg
in a Linux container on the current directory (same paths as on the Mac):

```sh
ln -s "$PWD/scripts/whydbg-docker" ~/.local/bin/whydbg
whydbg prog.c          # builds with gcc -g -O0 in the container, then opens GDB
whydbg ./prog args...  # or a Linux binary
(gdb) run
(gdb) why tui
```

x86-64 binaries work too, on Apple Silicon: emulated x86-64 containers cannot ptrace,
so whydbg runs them under qemu-user inside the arm64 container and attaches to qemu's
gdbstub. Start them with `why run` instead of `run`. `whydbg --x86 prog.c` builds for x86-64.
qemu's gdbstub has no write watchpoints, so whydbg first finds between which heap events a
location changed, then single-steps only those stretches. Multi-threaded programs skip
the single-stepping and report the intervals.

## Use it in your own GDB

```sh
pip install whydbg   # or clone this repository
gdb -x "$(python3 -c 'import whydbg, os; print(os.path.dirname(whydbg.__file__))')/gdbinit.py" ./your-program
```

Install your distribution's libc debug symbols (`libc6-dbg` on Debian/Ubuntu)
so whydbg can read `main_arena`. Without them only tcache bins are labelled.

## Roadmap

- rr backend for the "why" engine (reverse-continue instead of re-execution).
- Benchmark: 20-30 bug programs, plain GDB MCP vs whydbg MCP (success rate, tool calls, tokens).
- More verdicts: stack buffer overflow, uninitialized reads, out-of-bounds reads.

## Development

`scripts/check-triage.py` (in the dev container) builds `recparse.c`, generates its crash
corpus and checks that every input lands in the group of its real bug.


```sh
uv run --no-project --with pytest python -m pytest -q   # parser unit tests, no GDB needed
scripts/check-examples.sh                                 # verdicts for examples/*.c, in Docker
```

Each file in `examples/` starts with `// expect: <verdict>`. Adding a bug example is
adding a test.

On Apple Silicon, `PLATFORM=linux/amd64` does not work: the emulated container
cannot ptrace. CI runs the x86-64 GDB test on a real x86-64 runner.

## License

MIT
