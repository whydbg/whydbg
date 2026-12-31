"""Stubs so modules that `import gdb` can be unit-tested outside a GDB session.

Only installed when the real modules are absent (i.e. plain pytest, not inside
GDB). agent.py and gdb_plugin.py use gdb only inside functions, so a minimal
stub is enough to import them and test their pure logic (e.g. the `why ask`
command gate)."""
import sys
import types

if "gdb" not in sys.modules:
    g = types.ModuleType("gdb")
    g.error = type("error", (Exception,), {})

    class _Command:
        def __init__(self, *a, **k):
            pass

    g.Command = _Command
    g.COMMAND_USER = 0
    g.COMMAND_DATA = 0
    g.parameter = lambda *a, **k: False
    g.execute = lambda *a, **k: ""
    sys.modules["gdb"] = g

if "whydbg.gdb_plugin" not in sys.modules:
    gp = types.ModuleType("whydbg.gdb_plugin")
    gp.DIM = gp.RESET = gp.BOLD = ""
    sys.modules["whydbg.gdb_plugin"] = gp
