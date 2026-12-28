"""Drive `why tui` in a pseudo-terminal and check what is on screen.

Run in the Linux dev container. Builds its own copy of examples/uaf.c
(build/uaf-tui) and prints the screens so they can be inspected.
"""

import os
import pty
import select
import subprocess
import sys
import time

import pyte

COLS, ROWS = 120, 40


def main() -> int:
    if len(sys.argv) > 1:
        return explore(sys.argv[1], sys.argv[2:])
    os.makedirs("build", exist_ok=True)
    subprocess.run(["gcc", "-g", "-O0", "-o", "build/uaf-tui", "examples/uaf.c"], check=True)
    screen = pyte.Screen(COLS, ROWS)
    stream = pyte.ByteStream(screen)
    pid, fd = pty.fork()
    if pid == 0:
        os.environ.update(TERM="xterm-256color", LINES=str(ROWS), COLUMNS=str(COLS))
        os.execvp("gdb", ["gdb", "-q", "-nx", "-ex", "set confirm off",
                          "-ex", "set pagination off",  # the auto-verdict must not block on a pager
                          "-ex", "set debuginfod enabled off",
                          "-x", "src/whydbg/gdbinit.py", "-ex", "why track on",
                          "-ex", "run", "-ex", "why tui --trace", "build/uaf-tui"])
    import fcntl, struct, termios
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))

    def pump(seconds: float) -> None:
        end = time.time() + seconds
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.1)
            if r:
                try:
                    stream.feed(os.read(fd, 65536))
                except OSError:
                    return

    def text() -> str:
        return "\n".join(line.rstrip() for line in screen.display)

    def wait_for(needle: str, timeout: float = 60) -> bool:
        end = time.time() + timeout
        while time.time() < end:
            pump(0.3)
            if needle in text():
                return True
        return False

    ok = wait_for("Cause chain")
    first = text()
    print(first)
    for key in (b"p", b"p"):  # back two cause-chain steps: the culprit write, then malloc #4
        os.write(fd, key)
        pump(0.5)
    second = text()
    print("=" * COLS)
    print(second)
    os.write(fd, b"q")
    pump(0.5)
    os.write(fd, b"quit\n")
    pump(1)
    checks = [ok, "USE AFTER FREE" in first, ("write 0x4242424242424242" in first or "wrote \"BBBBBBBB\"" in first),
              "history of this chunk" in second, "write_note (uaf.c:35)" in second]
    print("checks:", checks)
    return 0 if all(checks) else 1


def explore(program: str, keys) -> int:
    """Open `why tui` on a program, send keys, print the final screen."""
    screen = pyte.Screen(COLS, ROWS)
    stream = pyte.ByteStream(screen)
    pid, fd = pty.fork()
    if pid == 0:
        os.environ.update(TERM="xterm-256color")
        os.execvp("gdb", ["gdb", "-q", "-nx", "-ex", "set confirm off", "-ex", "set pagination off",
                          "-x", "src/whydbg/gdbinit.py",
                          "-ex", "run", "-ex", "why tui --trace", program])
    import fcntl, struct, termios
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))

    def pump(sec):
        end = time.time() + sec
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.1)
            if r:
                try:
                    stream.feed(os.read(fd, 65536))
                except OSError:
                    return

    for _ in range(200):
        pump(0.3)
        if any("Cause chain" in l for l in screen.display):
            break
    names = {"tab": b"\t", "left": b"\x1b[D", "right": b"\x1b[C"}
    for k in keys:
        os.write(fd, names.get(k, k.encode()))
        pump(0.4)
    print("\n".join(l.rstrip() for l in screen.display))
    os.write(fd, b"q")
    pump(0.3)
    os.write(fd, b"quit\n")
    pump(0.5)
    return 0


if __name__ == "__main__":
    sys.exit(main())
