# SPDX-License-Identifier: GPL-2.0-or-later
"""AppImage launcher. Without arguments it opens the window; with them it is the command line."""
import os
import sys

here = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(here, "app"), os.path.join(here, "site-packages")]
sys.dont_write_bytecode = True
from linux_recover.cli import main  # noqa: E402

sys.exit(main(sys.argv[1:] or ["gui"]))
