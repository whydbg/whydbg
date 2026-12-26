# whydbg

> Ask your debugger why.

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

**Status: initial model.** Linux, glibc, x86-64 and aarch64, C/C++.

## Install

```sh
sudo apt install gdb libc6-dbg          # Fedora: dnf install gdb glibc-debuginfo
git clone https://github.com/whydbg/whydbg ~/.whydbg
echo "source ~/.whydbg/src/whydbg/gdbinit.py" >> ~/.gdbinit
```

Works alongside pwndbg, GEF and peda: source it after them. Needs GDB with Python 3 (any
distribution GDB) and the libc debug symbols, so whydbg can read `main_arena`; without
them only tcache bins are labelled.

## Use

Run the program in GDB as usual. When it crashes, whydbg prints its verdict.

| Command | What it does | Cost |
|---|---|---|
| `why` | The verdict, with the evidence and the crashing line. | Instant: reads the stopped process, changes nothing |
| `why trace` | Re-runs the program with heap tracking and watchpoints: where the memory was allocated, freed and overwritten, and which line wrote it. | Runs the program again from the start |
| `why tui [--trace]` | Full-screen view: cause chain, heap map over time, events. | Instant, or a re-run with `--trace` |
| `why report [path] [--trace]` | The same view as a self-contained HTML file to share. | Same |
| `why heap`, `why chunk <expr>` | Chunks of the main heap with free-bin labels and header checks; which chunk an address is in. | Instant |
| `why graph <expr>` | Objects reachable from a variable, dangling pointers marked. | Instant |
| `why who-wrote <expr>` | Re-runs and lists every write to an address since it was allocated. | Re-run |
| `why track on`, `why events` | Record heap calls from the start of the next `run`, and list them. | Slows the program |
| `why hints off` | Do not print the verdict on a crash. | |

Add `--json` to `why`, `why trace`, `why heap`, `why chunk` and `why graph` for scripts.

### Instant: `why`

`why` looks only at the stopped process: registers, the faulting instruction, locals
and struct fields, glibc's chunk headers and free lists. It never re-runs or modifies the
program, so the addresses you see are the ones pwndbg and your exploit see.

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
a function pointer overwritten (also in stripped binaries), out-of-bounds indexes, and a
function's address used as data (type confusion). When freed memory was already handed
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
   read as data), null-deref (naming the NULL expression, e.g. `a->db->conn`), or
   unknown, with the cause chain in time order.

### Real bugs

`scripts/check-realbugs.py` downloads the vulnerable releases, builds them with debug
info, runs the public proofs of concept and checks what `why trace` says (`why` for
MuJS, whose 56,000 heap calls make a traced re-run take minutes):

| Bug | whydbg says |
|---|---|
| **CVE-2021-3156** sudo "Baron Samedit" | heap overflow: `set_cmnd (sudoers.c:974)` wrote past the end of the 203-byte block from `set_cmnd (sudoers.c:960)` (through `to`) |
| **CVE-2020-24343** MuJS, garbage collector frees a running function | use after free (instant `why`, 0.5 s): `FT` in `jsR_run (jsrun.c:1378)` points into a 136-byte block that is in tcache[0x90] |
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

`examples/` holds 28 buggy programs (C and C++, threads, a stripped binary, a small
key-value store where the bad write happens hundreds of heap events before the crash).
Each declares the expected verdict; `scripts/check-examples.py` checks them, and CI runs
them on x86-64 and aarch64 Linux.

| | Correct verdicts (aarch64 Linux) |
|---|---|
| `why` (instant) | 19 exact, 9 "corrupted object" where the freed memory was reused (the most it can say) |
| `why trace` | 28/28 |

These are programs written for the test; the real bugs above are the check that matters.

### Core dumps

`gdb ./prog core` then `why` works the same way: it reads the heap through
glibc's symbols and reports what memory shows (a corrupted header and the block before it,
or the bad value inside the object a pointer refers to).

## Roadmap

- rr backend for the "why" engine (reverse-continue instead of re-execution).
- Show the verdict in pwndbg's and GEF's context panes.
- ASan builds and optimized (-O2) code.

## Development

```sh
pytest -q                                      # parser unit tests, no GDB needed
python3 scripts/check-examples.py              # instant verdicts for examples/
WHYDBG_MODE=trace python3 scripts/check-examples.py   # traced verdicts
python3 scripts/check-realbugs.py              # real CVEs (downloads and builds them)
```

Each file in `examples/` starts with `// expect: <verdict>` (the `why trace` verdict),
optionally `// instant: <verdict>` when memory alone says less, and `// cflags: ...`.
Adding a bug example is adding a test.

Working from macOS: `scripts/check-examples.sh` and `scripts/whydbg-docker ./prog` run the
same things in an arm64 Linux container (`docker/Dockerfile`).

## License

MIT
