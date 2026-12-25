"""Entry point for GDB: `source /path/to/whydbg/gdbinit.py` (or add it to ~/.gdbinit).

GDB's embedded Python may not see the site-packages where whydbg was
installed, so put the package's parent directory on sys.path first.
"""

import os
import sys

_here = os.path.dirname(os.path.abspath(__file__))
_parent = os.path.dirname(_here)
if _parent not in sys.path:
    sys.path.insert(0, _parent)

from whydbg import __version__  # noqa: E402
from whydbg import gdb_plugin  # noqa: E402

gdb_plugin.register()
if not os.environ.get("WHYDBG_AUTO"):
    print(f"whydbg {__version__} loaded: `run` (or `why run`), then `why explain` or `why tui`")
