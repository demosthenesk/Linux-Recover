# SPDX-License-Identifier: GPL-2.0-or-later
"""The part of the app that reads disks, run as a separate process.

The window itself never needs root. For a real disk, only this process is
started with pkexec. It takes one JSON request per line on standard input and
answers with one JSON event per line on standard output:

    {"do": "scan", "source": PATH, "offset": N or null, "type": "auto"}
    {"do": "recover", "keys": [[inode, generation], ...], "by_type": false, "target": PATH}
    {"do": "cancel"}

It ends when its input is closed.
"""

import json
import os
import queue
import sys
import threading
import time
from dataclasses import asdict

from .device import ReadOnlyDevice, writable_mounts
from .formats import open_filesystem
from .fsbase import FsError
from .partitions import find_filesystems
from .session import as_dict, save

BATCH = 2000


class Cancelled(Exception):
    pass


class Worker:
    def __init__(self, out):
        self.out = out
        self.requests = queue.Queue()
        self.cancel = threading.Event()
        self.device = self.fs = self.source = None
        self.items = []
        self._last = 0.0

    def send(self, event, **values):
        self.out.write(json.dumps({"event": event, **values}) + "\n")
        self.out.flush()

    def listen(self, lines):
        """Runs in its own thread, so that a cancel is seen during a scan."""
        for line in lines:
            try:
                request = json.loads(line)
            except ValueError:
                continue
            if request.get("do") == "cancel":
                self.cancel.set()
            else:
                # Here and not in run(), or a cancel sent right after a
                # request could be cleared before it is seen.
                self.cancel.clear()
                self.requests.put(request)
        self.cancel.set()
        self.requests.put(None)

    def progress(self, stage, done, total):
        if self.cancel.is_set():
            raise Cancelled
        now = time.monotonic()
        if now - self._last > 0.1:
            self._last = now
            self.send("progress", stage=stage, done=done, total=total)

    def run(self):
        self.send("ready", root=os.geteuid() == 0)
        while (request := self.requests.get()) is not None:
            try:
                {"scan": self.scan, "recover": self.recover}[request.pop("do")](**request)
            except Cancelled:
                self.send("cancelled")
            except PermissionError as e:
                self.send("error", kind="permission",
                          message=f"No permission to use {e.filename or 'this disk'}.")
            except (FsError, EOFError, OSError, ValueError, RuntimeError) as e:
                self.send("error", kind="failed", message=str(e))
            except Exception as e:          # keep the window informed of any fault
                self.send("error", kind="failed", message=f"{type(e).__name__}: {e}")

    def scan(self, source, offset=None, type="auto"):
        if self.device:
            self.device.close()
        self.device = self.fs = None
        self.items = []
        mounts = writable_mounts(source)
        if mounts:
            raise FsError(f"{source} is mounted read-write at {', '.join(mounts)}. Unmount it "
                           "first, because new writes can destroy deleted files.")
        self.device, self.source = ReadOnlyDevice(source), source
        if offset is None:
            found = find_filesystems(self.device)
            if len(found) > 1:
                self.send("partitions", choices=[
                    {"offset": o, "type": kind, "label": label, "size": size}
                    for o, (kind, label, size) in found])
                return
            offset = found[0][0] if found else 0
        self.device.enter(offset)
        self.fs = open_filesystem(self.device, None if type == "auto" else type)
        self.items = self.fs.scan(self.progress)
        for i in range(0, len(self.items), BATCH):
            self.send("items", items=[as_dict(item) for item in self.items[i:i + BATCH]])
        self.send("scanned", type=self.fs.fs_type, forced=self.fs.forced,
                  label=self.fs.label, size=self.fs.size,
                  offset=offset, warnings=list(dict.fromkeys(self.fs.warnings)))

    def recover(self, keys, by_type, target):
        if not self.fs:
            raise FsError("nothing has been scanned yet")
        wanted = {tuple(k) for k in keys}
        chosen = [i for i in self.items if (i.ino, i.generation) in wanted]
        result = save(self.fs, self.source, self.items, chosen, target, by_type, self.progress)
        self.send("recovered", **asdict(result))


def main():
    # Keep standard output for events only.
    out = os.fdopen(os.dup(1), "w", encoding="utf-8")
    os.dup2(2, 1)
    worker = Worker(out)
    threading.Thread(target=worker.listen, args=(sys.stdin,), daemon=True).start()
    try:
        worker.run()
    except BrokenPipeError:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
