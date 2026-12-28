# SPDX-License-Identifier: GPL-2.0-or-later
"""Drive the real window, without a screen, from scan to recovered files.

Set LINUX_RECOVER_SHOTS to a folder to keep pictures of each page.
"""

import hashlib
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

IMAGES = os.path.abspath(os.environ["LINUX_RECOVER_IMAGES"]) \
    if os.environ.get("LINUX_RECOVER_IMAGES") else ""
SHOTS = os.environ.get("LINUX_RECOVER_SHOTS", "")

try:
    from PySide6.QtCore import QElapsedTimer, QSettings, Qt
    from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox
    from linux_recover.disks import Disk
    from linux_recover.ui.main_window import MainWindow
except ImportError:
    QApplication = None

G = 1 << 30


@unittest.skipUnless(IMAGES and QApplication, "needs PySide6 and the test images")
class Window(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        cls.app.setStyle("Fusion")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        QSettings.setPath(QSettings.NativeFormat, QSettings.UserScope, self.temp.name)
        disks = [Disk("/dev/sda1", 1900 * G, "ext4", "DATA", "Big SSD", "/dev/sda", 20 * G,
                      ["/mnt/data"], True, ["/mnt/data"]),
                 Disk("/dev/nvme0n1p2", 470 * G, "ext4", "", "System SSD", "/dev/nvme0n1", 80 * G,
                      ["/"], True, ["/"]),
                 Disk("/dev/sdc1", 30 * G, "ext3", "OLD", "USB stick", "/dev/sdc")]
        for where in ("linux_recover.ui.pages.list_disks",):
            patch = mock.patch(where, lambda: disks)
            patch.start()
            self.addCleanup(patch.stop)
        self.messages = []
        for name in ("warning", "question"):
            patch = mock.patch.object(QMessageBox, name, lambda *a, **k: (
                self.messages.append(a[2]), QMessageBox.Yes)[1])
            patch.start()
            self.addCleanup(patch.stop)
        self.win = MainWindow(self.app)
        self.win.show()
        self.addCleanup(self.win.client.close)

    def wait(self, step, seconds=30):
        timer = QElapsedTimer()
        timer.start()
        while self.win.step != step:
            self.app.processEvents()
            self.assertLess(timer.elapsed(), seconds * 1000,
                            f"stuck at {self.win.step}: {self.messages}")
        self.app.processEvents()

    def shot(self, name):
        if SHOTS:
            for _ in range(5):
                self.app.processEvents()
            self.win.grab().save(os.path.join(SHOTS, name + ".png"))

    def scan(self, name):
        self.win.go("recover")
        source = self.win.pages["source"]
        with mock.patch.object(QFileDialog, "getOpenFileName",
                               lambda *a, **k: (os.path.join(IMAGES, name), "")):
            source.pick_image()
        self.assertTrue(source.start.isEnabled())
        self.shot("source")
        source.start.click()
        self.wait("results")

    def recover_to_folder(self):
        self.win.pages["results"].next.click()
        page = self.win.pages["destination"]
        self.assertFalse(page.start.isEnabled())
        out = os.path.join(self.temp.name, "out")
        os.mkdir(out)
        with mock.patch.object(QFileDialog, "getExistingDirectory", lambda *a, **k: out):
            page.folder_row.radio.click()
        self.shot("destination")
        page.start.click()
        self.wait("done")
        made, = os.listdir(out)
        return os.path.join(out, made)

    def test_whole_recovery(self):
        self.shot("dashboard")
        self.scan("ext4.img")
        self.shot("results")
        folder = self.recover_to_folder()
        self.shot("done")
        with open(os.path.join(IMAGES, "ext4.json")) as f:
            truth = json.load(f)["deleted"]
        for path, entry in truth.items():
            if entry["type"] == "file":
                with open(folder + "/recovered" + path, "rb") as f:
                    self.assertEqual(hashlib.sha256(f.read()).hexdigest(), entry["sha256"])
        self.assertEqual(self.messages, [])

    def test_other_filesystems(self):
        for name in ("fat32", "ntfs-fuse", "btrfs"):
            with self.subTest(name):
                self.scan(name + ".img")
                self.shot("results-" + name)
                model = self.win.pages["results"].model
                self.assertEqual(model.headerData(2, Qt.Horizontal), "Changed")
                self.assertTrue(any(model.index(i, 0).data() == "big.bin"
                                    and model.index(i, 2).data() for i in range(model.rowCount())))
        folder = self.recover_to_folder()
        self.assertTrue(os.path.exists(folder + "/recovered/project/src/main.txt"))

    def test_only_what_is_checked(self):
        self.scan("ext4.img")
        page = self.win.pages["results"]
        model = page.model
        model.check_all(False)
        self.assertFalse(page.next.isEnabled())
        project = next(model.index(i, 0) for i in range(model.rowCount())
                       if model.index(i, 0).data() == "project")
        self.assertTrue(model.setData(project, Qt.Checked, Qt.CheckStateRole))
        src = next(model.index(i, 0, project) for i in range(model.rowCount(project))
                   if model.index(i, 0, project).data() == "src")
        self.assertTrue(model.setData(src, Qt.Unchecked, Qt.CheckStateRole))
        self.assertEqual(model.data(project, Qt.CheckStateRole), Qt.PartiallyChecked)
        page.search.setText("zip")
        page._filter()
        self.assertEqual(model.rowCount(), 1)
        folder = self.recover_to_folder()
        files = [n for _, _, names in os.walk(folder + "/recovered") for n in names]
        self.assertEqual(files, ["backup.zip"])

    def test_lost_files_by_type(self):
        self.scan("ext2.img")
        self.assertTrue(self.win.pages["results"].by_type.isChecked())
        self.shot("results-lost")
        folder = self.recover_to_folder()
        self.shot("done-by-type")
        self.assertTrue(os.listdir(folder + "/by type"))

    def test_problems_are_explained(self):
        bad = os.path.join(self.temp.name, "bad.img")
        with open(bad, "wb") as f:
            f.write(bytes(100000))
        self.win.scan(bad, "auto", False)
        self.wait("source")
        self.assertIn("no supported filesystem", self.messages[-1].lower())

    def fake_pkexec(self, script):
        """Act as an ordinary user whose pkexec is this script."""
        path = os.path.join(self.temp.name, "pkexec")
        with open(path, "w") as f:
            f.write("#!/bin/sh\n" + script + "\n")
        os.chmod(path, 0o755)
        for patch in (mock.patch.dict(os.environ, PATH=self.temp.name + ":"
                                      + os.environ["PATH"]),
                      mock.patch("linux_recover.ui.client.os.geteuid", lambda: 1000)):
            patch.start()
            self.addCleanup(patch.stop)

    def test_password_refused_or_given(self):
        image = os.path.join(IMAGES, "ext4.img")
        self.fake_pkexec("exit 126")
        self.win.scan(image, "auto", True)
        self.wait("source")
        self.assertIn("password", self.messages[-1])
        self.fake_pkexec('exec "$@"')
        self.win.scan(image, "auto", True)
        self.wait("results")
        self.assertTrue(self.win.client.root)
        self.assertEqual(len(self.win.items), 18)

    def test_cancel(self):
        """Cancelling a save to a new image leaves no half-made image."""
        self.scan("ext4.img")
        self.win.pages["results"].by_type.setChecked(True)
        self.win.pages["results"].next.click()
        target = os.path.join(self.temp.name, "new.img")
        self.win.save(target)
        self.win.client.send("cancel")
        self.wait("destination")
        self.assertFalse(os.path.exists(target))
        self.win.save(target)
        self.wait("done")
        self.assertTrue(os.path.exists(target))

    def test_other_pages(self):
        for name in ("settings", "support"):
            self.win.go(name)
            self.shot(name)
        self.win.pages["settings"].dark.setChecked(False)
        self.assertEqual(self.win.theme(), "light")
        self.win.go("dashboard")
        self.shot("dashboard-light")


if __name__ == "__main__":
    unittest.main()
