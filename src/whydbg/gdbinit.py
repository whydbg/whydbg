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
print(f"whydbg {__version__} loaded: it names the bug when your program crashes "
      f"(`why` for more · `why hints line|off` to quiet it)")

from whydbg import integrations  # noqa: E402

integrations.setup()  # a panel in pwndbg's or GEF's context, when one is loaded
