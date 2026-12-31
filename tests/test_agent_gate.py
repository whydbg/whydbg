"""The `why ask` command gate (agent.check): read-only by default, and a few
commands barred even with --write because they run code outside GDB's
inspection. Regression tests for known bypasses (abbreviations, frame/thread
apply)."""
from whydbg import agent


def refused(cmd, write=False):
    return agent.check(cmd, write) is not None


def allowed(cmd, write=False):
    return agent.check(cmd, write) is None


def test_shell_python_barred_both_modes_including_abbrevs():
    for write in (False, True):
        for c in ("shell ls", "sh ls", "she ls", "shel ls", "!ls",
                  "python print(1)", "py print(1)", "pyt x", "pi",
                  "pipe x | y", "| cat", "source /tmp/x", "so /tmp/x",
                  'eval "shell id"', "make", "ma", "compile code int x;",
                  "guile x", "dump binary memory f 0 1", "quit", "q"):
            assert refused(c, write), (c, write)


def test_nested_executors_barred():
    for write in (False, True):
        for c in ("frame apply 1 shell id", "f apply 1 python x",
                  "thread apply 1 shell id", "t apply all shell id",
                  "faas shell id", "taas python x", "with x -- shell id",
                  "commands", "command"):
            assert refused(c, write), (c, write)


def test_inspection_allowed_read_only():
    for c in ("info registers", "bt", "backtrace", "p x", "print x",
              "x/8xg $sp", "frame 1", "f 2", "telescope $sp", "vmmap",
              "registers", "deref $sp", "list", "ptype x", "disassemble"):
        assert allowed(c, False), c


def test_read_only_blocks_state_change_but_write_allows():
    assert refused("set $pc = 0", False)
    assert refused("run", False)
    assert allowed("set $pc = 0", True)
    assert allowed("continue", True)


def test_set_logging_barred():
    assert refused("set logging on", False)
    assert refused("set logging on", True)
