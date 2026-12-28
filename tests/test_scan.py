# SPDX-License-Identifier: GPL-2.0-or-later
"""Check the scanner against the images made by make_images.py.

    LINUX_RECOVER_IMAGES=FOLDER python3 -m unittest discover -s tests -v
"""

import contextlib
import hashlib
import io
import json
import os
import random
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from linux_recover.cli import main                          # noqa: E402
from linux_recover.device import ReadOnlyDevice             # noqa: E402
from linux_recover.formats import open_filesystem        # noqa: E402
from linux_recover.fsbase import GOOD, LOST, FsError    # noqa: E402
from linux_recover.recover import read_range, savable            # noqa: E402

IMAGES = os.environ.get("LINUX_RECOVER_IMAGES", "")

# The fewest deleted files (not folders) that must be found with their full
# path and exact contents, out of 13 on each image.
EXPECTED = {
    "ext2": 0,              # the kernel wipes everything and there is no journal
    "ext2-classic": 12,     # an empty file looks the same as a wiped one
    "ext3": 13, "ext3-1k": 13, "ext4": 13, "ext4-1k": 13, "ext4-nocsum": 13,
    "ext4-inline": 13, "ext4-unclean": 13,
    "ext4-reused": 8,       # new files took over some of the space
    "ext3-old": 0,
    "ext4-old": 0,          # the journal has moved on, so nothing old is left in it
    "fat12": 11, "fat16": 11, "fat32": 11,      # the two in pieces cannot be followed
    "fat32-reused": 0, "exfat": 13, "exfat-reused": 0,
    "ntfs": 0,              # the Linux driver erases names; see test_contents
    "ntfs-fuse": 13, "ntfs-reused": 0,
    "btrfs": 13, "btrfs-single": 13, "btrfs-zlib": 13, "btrfs-zstd": 13, "btrfs-lzo": 13,
    "btrfs-reused": 11, "xfs": 13, "xfs-old": 13, "xfs-reused": 9,
    "hfsplus": 2,           # no journal, and the table was tidied over the old records
    "hfsplus-journal": 13, "hfsplus-reused": 0,
}
# These have no inode numbers; the kernel makes them up.
NO_INODES = ("fat12", "fat16", "fat32", "exfat")


def file_hash(filename):
    with open(filename, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def contents(fs, item):
    """Read a deleted file the way it would be saved."""
    out = bytearray(item.size)
    for pos, data in read_range(fs, item):
        out[pos:pos + len(data)] = data
    return bytes(out)


@unittest.skipUnless(IMAGES, "set LINUX_RECOVER_IMAGES to the folder of test images")
class ScanImages(unittest.TestCase):
    def check(self, name):
        image = os.path.join(IMAGES, name + ".img")
        with open(os.path.join(IMAGES, name + ".json")) as f:
            truth = json.load(f)
        before = file_hash(image)
        with ReadOnlyDevice(image) as device:
            fs = open_filesystem(device)
            self.assertEqual(fs.fs_type, name.split("-")[0])
            items = fs.scan()
            numbered = fs.fs_type not in NO_INODES
            exact, wrong = set(), []
            for item in items:
                if item.path is None or item.is_dir:
                    continue
                path = item.path.decode()
                kept = truth["kept"].get(path)
                self.assertFalse(kept and (kept["inode"] == item.ino or not numbered),
                                 f"a kept file was listed: {path}")
                known = truth["deleted"].get(path)
                if not known or item.status != GOOD:
                    continue
                data = contents(fs, item)
                same = ((item.ino == known["inode"] or not numbered) and item.size == known["size"]
                        and hashlib.sha256(data).hexdigest() == known["sha256"])
                exact.add(path) if same else wrong.append(path)
        self.assertEqual(before, file_hash(image), "the image was changed")
        if truth["scenario"] != "reused":
            # Data that a kept file overwrote and then freed cannot be told apart.
            self.assertEqual(wrong, [], "rated good but the contents differ")
        files = [p for p, e in truth["deleted"].items() if e["type"] == "file"]
        folders = {p for p, e in truth["deleted"].items() if e["type"] == "folder"}
        found_folders = {i.path.decode() for i in items if i.is_dir and i.path}
        if numbered:
            inodes = {e["inode"] for e in truth["deleted"].values()}
            listed = {i.ino for i in items}
        else:
            inodes = set(truth["deleted"])
            listed = {i.path.decode() for i in items if i.path}
        rated = [i.status for i in items]
        print(f"\n{name}: {len(exact)}/{len(files)} files exact, "
              f"{len(folders & found_folders)}/{len(folders)} folders named, "
              f"{len(inodes & listed)}/{len(inodes)} deletions noticed, "
              f"{len(rated) - rated.count(LOST)} listed with data, wrong {wrong}",
              file=sys.stderr)
        self.assertGreaterEqual(len(exact), EXPECTED[name], sorted(set(files) - exact))
        if truth["scenario"] != "reused" and name != "hfsplus":
            self.assertEqual(inodes - listed, set(), "deletions that were not noticed")


for _name in EXPECTED:
    setattr(ScanImages, "test_" + _name.replace("-", "_"),
            lambda self, n=_name: self.check(n))


class BadInput(unittest.TestCase):
    def test_not_a_filesystem(self):
        with tempfile.NamedTemporaryFile() as f:
            f.write(b"\0" * 100000)
            f.flush()
            with ReadOnlyDevice(f.name) as device, self.assertRaises(FsError):
                open_filesystem(device)

    def test_folder_is_refused(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["list", "/"]), 1)

    @unittest.skipUnless(IMAGES, "needs the test images")
    def test_damaged_images_do_not_crash(self):
        """Random damage may lose files but must not raise other errors."""
        for name in DAMAGE:
            with self.subTest(name):
                damage(name, 4)


@unittest.skipUnless(IMAGES, "needs the test images")
class OtherWays(unittest.TestCase):
    def test_contents(self):
        """The Linux NTFS driver erases names, but every file must still be found."""
        with open(os.path.join(IMAGES, "ntfs.json")) as f:
            truth = json.load(f)["deleted"]
        with ReadOnlyDevice(os.path.join(IMAGES, "ntfs.img")) as device:
            fs = open_filesystem(device)
            found = {i.ino: hashlib.sha256(contents(fs, i)).hexdigest()
                     for i in fs.scan() if not i.is_dir and i.status == GOOD}
        self.assertEqual(found, {e["inode"]: e["sha256"] for e in truth.values()
                                 if e["type"] == "file"})

    def test_damaged_first_sector(self):
        """With the type chosen by hand, the spare copy is used."""
        for name, start, size in (("fat32", 0, 512), ("exfat", 0, 512), ("ntfs-fuse", 0, 512),
                                  ("btrfs", 65536, 4096), ("xfs", 0, 512),
                                  ("hfsplus-journal", 1024, 512)):
            with self.subTest(name), tempfile.NamedTemporaryFile() as f:
                shutil.copyfile(os.path.join(IMAGES, name + ".img"), f.name)
                with open(f.name, "r+b") as out:
                    out.seek(start)
                    out.write(bytes(size))
                with ReadOnlyDevice(f.name) as device:
                    with self.assertRaises(FsError):
                        open_filesystem(device)
                    fs = open_filesystem(device, name.split("-")[0])
                    self.assertIn(b"/big.bin", [i.path for i in fs.scan() if i.status == GOOD])
                    self.assertTrue(fs.warnings)

    def test_wrong_type_is_refused(self):
        with ReadOnlyDevice(os.path.join(IMAGES, "fat32.img")) as device:
            for name in ("ntfs", "exfat", "btrfs", "xfs", "hfsplus", "ext4", "fat16"):
                with self.subTest(name), self.assertRaises((FsError, EOFError)):
                    open_filesystem(device, name)

    def test_windows_clears_half_of_the_first_cluster(self):
        with tempfile.NamedTemporaryFile() as f:
            shutil.copyfile(os.path.join(IMAGES, "fat32.img"), f.name)
            with open(f.name, "r+b") as out:
                # Add 65,536 to a file's place: move its data and entry there.
                with ReadOnlyDevice(f.name) as device:
                    fs = open_filesystem(device)
                    item = next(i for i in fs.scan() if i.path == b"/photo one.png")
                    first, count = item.map.runs[0][1:3]
                    data = fs.read_blocks(first, count)
                    self.assertEqual(fs.allocated_in(first + 65536, count), 0)
                    out.seek(fs.heap + (first - 2) * fs.block_size)
                    out.write(bytes(len(data)))
                    out.seek(fs.heap + (first + 65536 - 2) * fs.block_size)
                    out.write(data)
            with ReadOnlyDevice(f.name) as device:
                fs = open_filesystem(device)
                item = next(i for i in fs.scan() if i.path == b"/photo one.png")
                self.assertEqual(item.map.runs[0][1], first + 65536)
                self.assertEqual(contents(fs, item), data[:item.size])


DAMAGE = ("ext4", "ext3-1k", "ext4-inline", "fat12", "fat32", "exfat", "ntfs-fuse", "btrfs",
          "btrfs-zstd", "xfs", "hfsplus-journal")


def damage(name, rounds, seed=1):
    """Scan and read an image with random damage in what looks like its tables."""
    rng = random.Random(f"{name} {seed}")
    with open(os.path.join(IMAGES, name + ".img"), "rb") as f:
        data = f.read()
    tables = [at for at in range(0, len(data), 512)
              if 64 <= data.count(0, at, at + 512) < 512]
    for n in range(rounds):
        with tempfile.NamedTemporaryFile() as f:
            shutil.copyfile(os.path.join(IMAGES, name + ".img"), f.name)
            with open(f.name, "r+b") as out:
                for _ in range((20, 200, 2000)[n % 3]):
                    out.seek(rng.choice(tables) + rng.randrange(512))
                    out.write(bytes([rng.randrange(256)]))
            with ReadOnlyDevice(f.name) as device:
                try:
                    fs = open_filesystem(device)
                    items = fs.scan()
                except (FsError, EOFError):
                    continue
                for item in savable(items):
                    if item.size is not None and item.size < 1 << 24:
                        try:
                            for _ in read_range(fs, item):
                                pass
                        except (OSError, EOFError, ValueError):
                            pass


if __name__ == "__main__":
    unittest.main()
