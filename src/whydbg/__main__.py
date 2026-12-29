"""The `whydbg` command — ordinary Python, run from a shell, never inside GDB.

whydbg itself runs inside GDB. This helper only wires it in: it adds one line to
your ~/.gdbinit so GDB loads the plugin on start. It never imports `gdb`, so it
is safe to run anywhere `pip install whydbg` put it.
"""

import argparse
import os

from whydbg import __version__

# GDB runs this at start; importing the module registers the commands.
_LOAD_LINE = "python import whydbg.gdbinit  # whydbg: ask your debugger why"


def _gdbinit_path() -> str:
    return os.path.expanduser("~/.gdbinit")


def _enabled(path: str) -> bool:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return any("import whydbg.gdbinit" in line for line in fh)
    except FileNotFoundError:
        return False


def install() -> int:
    path = _gdbinit_path()
    if _enabled(path):
        print(f"whydbg: already enabled in {path}")
        return 0
    with open(path, "a", encoding="utf-8") as fh:
        fh.write("\n" + _LOAD_LINE + "\n")
    print(f"whydbg: enabled in {path}. Start gdb, run your program, and `why` "
          f"explains any crash. (You also need libc debug symbols: "
          f"`sudo apt install gdb libc6-dbg`.)")
    return 0


def uninstall() -> int:
    path = _gdbinit_path()
    if not _enabled(path):
        print(f"whydbg: not enabled in {path}")
        return 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        lines = fh.readlines()
    kept = [ln for ln in lines if "import whydbg.gdbinit" not in ln]
    with open(path, "w", encoding="utf-8") as fh:
        fh.writelines(kept)
    print(f"whydbg: removed from {path}")
    return 0


def gdbinit_file() -> int:
    import whydbg
    print(os.path.join(os.path.dirname(os.path.abspath(whydbg.__file__)), "gdbinit.py"))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="whydbg",
        description="A GDB plugin that explains why a C/C++ program crashed. "
                    "This command only wires it into GDB; the plugin runs inside GDB.")
    p.add_argument("--version", action="version", version=f"whydbg {__version__}")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("install", help="add the load line to ~/.gdbinit")
    sub.add_parser("uninstall", help="remove the load line from ~/.gdbinit")
    sub.add_parser("path", help="print the gdbinit.py path, to `source` it manually")
    args = p.parse_args(argv)

    if args.cmd == "install":
        return install()
    if args.cmd == "uninstall":
        return uninstall()
    if args.cmd == "path":
        return gdbinit_file()

    print(f"whydbg {__version__} — ask your debugger why.\n")
    print("Enable it in GDB:")
    print("    whydbg install            # adds one line to ~/.gdbinit\n")
    print("Or add that line yourself:")
    print(f"    {_LOAD_LINE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
