# SPDX-License-Identifier: GPL-2.0-or-later
"""Starts the worker process and talks to it (see worker.py)."""

import json
import os
import shutil
import sys
import tempfile
import zipapp

from PySide6.QtCore import QObject, QProcess, Signal

PACKAGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class WorkerClient(QObject):
    event = Signal(dict)
    stopped = Signal(str)           # the reason, when it ends without being asked to

    def __init__(self, parent=None):
        super().__init__(parent)
        self.process = None
        self.root = False
        self._buffer = b""
        self._folder = None

    @property
    def running(self):
        return self.process is not None

    def _bundle(self):
        """Pack the worker into one file. Root cannot read inside an AppImage
        that an ordinary user has mounted, so it needs a copy outside it."""
        if not self._folder:
            self._folder = tempfile.mkdtemp(prefix="linux-recover-")
            stage = os.path.join(self._folder, "app")
            shutil.copytree(PACKAGE, os.path.join(stage, "linux_recover"),
                            ignore=shutil.ignore_patterns("ui", "__pycache__"))
            with open(os.path.join(stage, "__main__.py"), "w") as f:
                f.write("import sys\nfrom linux_recover.worker import main\nsys.exit(main())\n")
            zipapp.create_archive(stage, os.path.join(self._folder, "worker.pyz"))
            shutil.rmtree(stage)
        return os.path.join(self._folder, "worker.pyz")

    def start(self, root):
        """Start the worker, or keep it if it is already right."""
        root = root and os.geteuid() != 0
        if self.process and (self.root or not root):
            return
        self.stop()
        python = os.path.realpath(sys.executable)
        command = [python, "-I", self._bundle()]
        if root:
            command = ["pkexec", *command]
        self.root, self._buffer = root, b""
        self.process = process = QProcess(self)
        process.readyReadStandardOutput.connect(lambda: self._read(process))
        process.finished.connect(lambda code, _status: self._finished(process, code))
        process.errorOccurred.connect(lambda e: self._failed(process, e))
        process.start(command[0], command[1:])

    def send(self, do, **values):
        if self.process:
            self.process.write((json.dumps({"do": do, **values}) + "\n").encode())

    def _read(self, process):
        if process is not self.process:
            return
        self._buffer += bytes(process.readAllStandardOutput().data())
        *lines, self._buffer = self._buffer.split(b"\n")
        for line in lines:
            if process is not self.process:
                return
            self.event.emit(json.loads(line))

    def _finished(self, process, code):
        if process is not self.process:
            return
        self._read(process)
        problem = bytes(process.readAllStandardError().data()).decode(errors="replace").strip()
        root, self.process = self.root, None
        if root and code in (126, 127):
            self.stopped.emit("The password was not accepted, so the disk was not opened.")
        else:
            self.stopped.emit("The scanner stopped unexpectedly."
                              + (f"\n{problem.splitlines()[-1]}" if problem else ""))

    def _failed(self, process, error):
        if process is self.process and error == QProcess.FailedToStart:
            root, self.process = self.root, None
            self.stopped.emit("pkexec is not installed, so a real disk cannot be opened. "
                              "Install polkit, or start this app with sudo."
                              if root else "The scanner could not be started.")

    def stop(self):
        process, self.process = self.process, None
        if process:
            # Closing its input makes it cancel, clean up and leave.
            process.closeWriteChannel()
            process.waitForFinished(5000)

    def close(self):
        self.stop()
        if self._folder:
            shutil.rmtree(self._folder, ignore_errors=True)
            self._folder = None
