# Contributing to whydbg

Thanks for helping. whydbg is a GDB plugin that names *why* a C/C++ program
crashed. The most valuable contribution is a crash it gets wrong.

## Report a crash it gets wrong

This is the bug report I care about most. Open an issue with:

- The smallest program or input that reproduces it (source if you can share it).
- What `why` printed.
- What the bug actually was.
- Your platform: `gdb --version`, the architecture (x86-64 or aarch64), and the
  glibc version (`ldd --version`).

A wrong verdict with a reproducer is worth more than a feature request.

## Set up

```sh
git clone https://github.com/whydbg/whydbg
cd whydbg
pip install -e .          # or just add src/ to PYTHONPATH
```

Load it in GDB (add to `~/.gdbinit` to make it permanent):

```sh
echo "source $(pwd)/src/whydbg/gdbinit.py" >> ~/.gdbinit
```

It loads next to pwndbg / GEF / peda; it does not replace them.

## Run the tests

```sh
pytest                                   # pure unit tests, no GDB needed
tests/integration/*.sh                   # end-to-end, need GDB on Linux
scripts/check-realbugs.py                # builds real CVEs and checks verdicts
```

The pure tests (`tests/test_elf.py`, `tests/test_recorder.py`) import no `gdb`
module and run anywhere. The integration and real-bug scripts need GDB on Linux;
CI runs them on x86-64 and aarch64 across glibc 2.23–2.39.

## Scope

whydbg stays a **light** plugin: instant `why` reads only the stopped process;
anything that re-runs the program is opt-in (`why trace`, `why diff`, parts of
`why func`/`taint`). Keep that split. New analysis that needs a re-run belongs
behind an explicit command, never in the default `why`.

Supported target: Linux, glibc, x86-64 and aarch64, C/C++. Pure Python on GDB's
own API, no third-party runtime dependencies.

## Branches and releases

Two long-lived branches:

- **`main`** — stable. Every commit is a known-good state. Releases are tagged
  here as `vX.Y.Z`. Do not commit to it directly; it only receives merges from
  `develop` (releases) and `hotfix/*`.
- **`develop`** — integration. Day-to-day work lands here first.

Short-lived branches, cut from `develop` and merged back by PR:

- `feat/<slug>` — a new command or capability.
- `fix/<slug>` — a wrong verdict or a bug.
- `docs/<slug>` — README, docs, GIFs.
- `chore/<slug>` — tooling, CI, refactors.

An urgent fix for a released bug is a `hotfix/<slug>` cut from `main`, merged to
both `main` and `develop`.

Versioning is [SemVer](https://semver.org). The single source of truth is
`__version__` in `src/whydbg/__init__.py`. To release: bump it on `develop`,
merge `develop` into `main`, then tag:

```sh
git tag -a v0.1.0 -m 'whydbg 0.1.0' && git push origin v0.1.0
```

## Pull requests

- One change per PR; describe what crash or case it improves.
- Add a test: a pure unit test if it fits, otherwise a line in an integration
  script or `check-realbugs.py`.
- Keep code English; keep the diff small.

MIT licensed. By contributing you agree your work is released under the same.
