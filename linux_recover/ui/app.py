# SPDX-License-Identifier: GPL-2.0-or-later
"""Starts the graphical app."""

import signal
import sys

from PySide6.QtWidgets import QApplication

from .. import APP_NAME, VERSION
from .main_window import MainWindow


def main(argv=None):
    app = QApplication([sys.argv[0], *(argv or [])])
    app.setApplicationName("linux-recover")
    app.setApplicationDisplayName(APP_NAME)
    app.setApplicationVersion(VERSION)
    app.setDesktopFileName("linux-recover")
    app.setStyle("Fusion")
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    window = MainWindow(app)
    window.show()
    return app.exec()
