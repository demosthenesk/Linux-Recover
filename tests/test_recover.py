# SPDX-License-Identifier: GPL-2.0-or-later
"""Check saving and the search by file type. The first group needs no images."""

import bz2
import contextlib
import gzip
import hashlib
import io
import json
import lzma
import os
import random
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from linux_recover.carve import carve    # noqa: E402
from linux_recover.cli import main                          # noqa: E402
from linux_recover.device import ReadOnlyDevice             # noqa: E402
from linux_recover.extfs import ExtFS                      # noqa: E402
from linux_recover.disks import destinations, parse      # noqa: E402
from linux_recover.filetypes import SIGNATURES             # noqa: E402
from linux_recover.recover import Destination, RecoverError, safe_parts     # noqa: E402
from make_images import archive, png, text                  # noqa: E402

IMAGES = os.environ.get("LINUX_RECOVER_IMAGES", "")
BS = 1024


class FakeFS:
    """Just enough of a filesystem to search: blocks, and which are in use."""

    def __init__(self, blocks, used=(), extents=True):
        self.data = b"".join(b.ljust(BS, b"\0") for b in blocks)
        self.block_size = BS
        self.first_block, self.end_block, self.group_size = 0, len(blocks), 8 * BS
        self.group_count = -(-len(blocks) // self.group_size)
        self.has_block_lists = not extents
        self.bits = sum(1 << b for b in used)

    def read_blocks(self, block, count):
        return self.data[block * BS:(block + count) * BS]

    def cached_bits(self, group):
        return self.bits >> group * 8 * BS & (1 << 8 * BS) - 1


def split(data):
    return [data[i:i + BS] for i in range(0, len(data), BS)]


def found(fs):
    out = []
    for stream, length, ext, verified in carve(fs, ()):
        out.append((ext, verified, stream.read(0, length)))
    return out


class SearchByType(unittest.TestCase):
    def setUp(self):
        self.rng = random.Random(5)

    def test_formats(self):
        z = io.BytesIO()
        with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as f:
            f.writestr("word/document.xml", "text " * 500)
        files = [("png", png(self.rng, 40, 40)), ("zip", archive(self.rng)),
                 ("docx", z.getvalue()), ("gz", gzip.compress(self.rng.randbytes(5000))),
                 ("txt", text(self.rng, 3000))]
        blocks = [self.rng.randbytes(BS)]
        for _, data in files:
            blocks += split(data) + [bytes(BS)]
        self.assertEqual(found(FakeFS(blocks)), [(e, e != "txt", d) for e, d in files])

    def test_more_formats(self):
        """One small file of many formats, each between other data."""
        rng, plain = self.rng, text(self.rng, 6000)
        tar = io.BytesIO()
        with tarfile.open(fileobj=tar, mode="w") as t:
            info = tarfile.TarInfo("a.txt")
            info.size = len(plain)
            t.addfile(info, io.BytesIO(plain))
        pixels = rng.randbytes(40 * 30 * 3)
        frame = b"\xff\xfb\x90\x00" + bytes(413)
        track = b"\0\x90\x40\x40" * 900 + b"\0\xff\x2f\0"
        strip = struct.pack("<H", 2) + struct.pack("<HHII", 273, 4, 1, 64) + struct.pack(
            "<HHII", 279, 4, 1, len(pixels)) + bytes(4)
        body = rng.randbytes(5000)
        files = [
            ("bz2", bz2.compress(plain), True), ("xz", lzma.compress(plain), True),
            ("tar", tar.getvalue(), True),
            ("bmp", struct.pack("<2sIIIIiiHHIIiiII", b"BM", 54 + len(pixels), 0, 54, 40, 40, 30,
                                1, 24, 0, len(pixels), 0, 0, 0, 0) + pixels, False),
            ("tif", (b"II*\0" + struct.pack("<I", 8) + strip).ljust(64, b"\0") + pixels, False),
            ("mp3", b"ID3\3\0\0\0\0\0\x0a" + bytes(10) + frame * 20, False),
            ("mid", b"MThd" + struct.pack(">IHHH4sI", 6, 0, 1, 96, b"MTrk", len(track)) + track,
             True),
            ("rtf", b"{\\rtf1 {\\b " + b"some words " * 400 + b"\\}}}", True),
            ("deb", b"!<arch>\n" + b"debian-binary".ljust(48) + b"4         `\n2.0\n" +
             b"data.tar".ljust(48) + b"5000      `\n" + body, False),
            ("torrent", b"d8:announce4:http4:infod6:pieces5000:" + body + b"ee", True),
            ("pcap", struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(
                struct.pack("<4I", 9, 9, 100, 100) + rng.randbytes(100) for _ in range(30)), False),
            ("html", b"<!DOCTYPE html>\n" + plain, False),
            ("txt", b"BMW, MZ and GIF are words.\n" + plain, False),
        ]
        blocks = []
        for _, data, _ in files:
            blocks += split(data) + [bytes(BS)]
        got = sorted(found(FakeFS(blocks)))
        self.assertEqual([(e, v, len(d)) for e, v, d in got],
                         sorted((e, v, len(d)) for e, d, v in files))
        self.assertEqual({d for *_, d in got}, {d for _, d, _ in files})

    def test_noise_after_any_magic(self):
        """Damaged files must neither crash a check nor count as whole."""
        for offset, magic, ext, _ in SIGNATURES:
            for _ in range(5):
                data = self.rng.randbytes(offset) + magic + self.rng.randbytes(5 * BS)
                got = found(FakeFS(split(data[:5 * BS])))
                self.assertFalse([g[:2] for g in got if g[1]], ext)

    def test_steps_over_used_blocks(self):
        parts = split(png(self.rng, 60, 60))
        blocks = parts[:3] + [b"in use"] * 2 + parts[3:]
        self.assertEqual(found(FakeFS(blocks, used=(3, 4))), [("png", True, b"".join(parts))])

    def test_steps_over_map_blocks_on_ext2(self):
        data = png(self.rng, 400, 300)
        parts = split(data)
        self.assertGreater(len(parts), 12 + 256)
        blocks = parts[:12] + [bytes(BS)] + parts[12:268] + [bytes(BS)] * 2 + parts[268:]
        self.assertEqual(found(FakeFS(blocks, extents=False)), [("png", True, data)])

    def test_follows_old_map_blocks(self):
        """A file in shuffled pieces, whose freed map blocks are still there."""
        data = png(self.rng, 420, 300)
        parts = split(data)
        tail = list(range(12, len(parts)))
        pieces = [tail[i:i + 20] for i in range(0, len(tail), 20)]
        self.rng.shuffle(pieces)
        # Keep block 12 right after the first twelve, as the kernel does.
        order = [12] + [n for p in pieces for n in p if n != 12]
        where = {n: 13 + i for i, n in enumerate(order)}
        listed = [where[n] for n in tail]
        self.assertGreater(len(listed), 256)
        pack = lambda numbers: struct.pack(f"<{len(numbers)}I", *numbers)
        base = 13 + len(order)
        blocks = [b"in use"] + parts[:12] + [parts[n] for n in order]
        blocks += [pack(listed[:256]), pack([base + 2]), pack(listed[256:])]
        self.assertEqual(found(FakeFS(blocks, used=(0,), extents=False)),
                         [("png", True, data)])

    def test_first_blocks_in_two_pieces(self):
        data = png(self.rng, 100, 100)
        parts = split(data)
        listed = struct.pack(f"<{len(parts) - 12}I", *range(16, 4 + len(parts)))
        blocks = [b"in use"] + parts[:5] + [b"in use"] * 3 + parts[5:] + [listed]
        used = (0, 6, 7, 8)
        self.assertEqual(blocks[16], parts[12])
        self.assertEqual(found(FakeFS(blocks, used, extents=False)), [("png", True, data)])

    def test_damaged_file_is_not_saved(self):
        data = bytearray(png(self.rng, 60, 60))
        data[5000] ^= 1
        self.assertEqual(found(FakeFS(split(bytes(data)) + [bytes(BS)])), [])

    def test_random_data_is_quiet(self):
        blocks = [self.rng.randbytes(BS) for _ in range(5000)]
        self.assertEqual(found(FakeFS(blocks)), [])


class Saving(unittest.TestCase):
    def test_paths_cannot_escape(self):
        self.assertEqual(safe_parts(b"/../a/./b//c"), [b"__", b"a", b"_", b"b", b"c"])

    def test_destination_must_be_empty(self):
        with tempfile.TemporaryDirectory() as folder:
            open(os.path.join(folder, "x"), "w").close()
            with self.assertRaises(RecoverError):
                Destination(folder, __file__)

    def test_names_for_fat(self):
        with tempfile.TemporaryDirectory() as folder:
            dest = Destination(folder, __file__)
            self.assertFalse(dest.strict)
            dest.strict = True
            target = dest.place([b"what?", "Έγγραφα: 1.".encode()], b"inode 5")
            self.assertEqual(os.path.relpath(target, dest.root),
                             "what_/Έγγραφα_ 1_".encode())

    def test_names_in_use_get_a_tag(self):
        with tempfile.TemporaryDirectory() as folder:
            dest = Destination(folder, __file__)
            for want in (b"a.txt", b"a (inode 5).txt", b"a (inode 5 2).txt"):
                target = dest.place([b"d", b"a.txt"], b"inode 5")
                dest.create(target).close()
                self.assertEqual(os.path.basename(target), want)


class ChooseDisks(unittest.TestCase):
    TREE = {"blockdevices": [
        {"path": "/dev/loop1", "type": "loop", "size": 9, "fstype": "squashfs"},
        {"path": "/dev/sda", "type": "disk", "size": 100, "fstype": None, "model": "Big",
         "children": [
             {"path": "/dev/sda1", "type": "part", "size": 50, "fstype": "ext4",
              "mountpoints": ["/"], "fsavail": 10},
             {"path": "/dev/sda2", "type": "part", "size": 50, "fstype": "ext4",
              "mountpoints": [None], "fsavail": None}]},
        {"path": "/dev/sdb", "type": "disk", "size": 30, "fstype": None, "model": "Stick",
         "children": [
             {"path": "/dev/sdb1", "type": "part", "size": 30, "fstype": "vfat",
              "mountpoints": ["/media/usb"], "fsavail": 5}]}]}
    WRITABLE = {"/dev/sda1": ["/"], "/dev/sdb1": ["/media/usb"]}

    def test_sources_and_destinations(self):
        disks = parse(self.TREE, lambda p: self.WRITABLE.get(p, []))
        self.assertEqual([d.path for d in disks], ["/dev/sda1", "/dev/sda2", "/dev/sdb1"])
        self.assertEqual([d.path for d in disks if d.can_scan], ["/dev/sda2"])
        self.assertIn("live USB", disks[0].problem)
        self.assertEqual([(folder, same) for _, folder, same in
                          destinations(disks, "/dev/sda2")],
                         [("/media/usb", False), ("/", True)])


@unittest.skipUnless(IMAGES, "set LINUX_RECOVER_IMAGES to the folder of test images")
class RecoverImages(unittest.TestCase):
    def run_tool(self, name, *extra):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        out = os.path.join(self.temp.name, "out")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = main(["recover", os.path.join(IMAGES, name + ".img"), out, *extra])
        self.assertEqual(code, 0)
        with open(os.path.join(IMAGES, name + ".json")) as f:
            return out, json.load(f)

    def test_tree_is_restored(self):
        for name in ("ext2-classic", "ext3", "ext4", "ext4-inline", "ext4-unclean",
                     "exfat", "ntfs-fuse", "btrfs", "btrfs-zstd", "xfs", "hfsplus-journal"):
            with self.subTest(name):
                out, truth = self.run_tool(name)
                for path, entry in truth["deleted"].items():
                    if name == "ext2-classic" and path == "/empty.txt":
                        continue
                    target = out + "/recovered" + path
                    if entry["type"] == "folder":
                        self.assertTrue(os.path.isdir(target), path)
                        continue
                    with open(target, "rb") as f:
                        self.assertEqual(hashlib.sha256(f.read()).hexdigest(),
                                         entry["sha256"], path)
                    self.assertTrue(stat.S_IMODE(os.stat(target).st_mode) & 0o600)

    def test_guided(self):
        with tempfile.TemporaryDirectory() as folder:
            answers = iter([os.path.join(IMAGES, "ext4.img"), "", "y", "*.txt", "n", folder])
            with mock.patch("builtins.input", lambda _: next(answers)), \
                    mock.patch("linux_recover.guide.list_disks", lambda: []), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main([]), 0)
            self.assertIn("/big.bin", out.getvalue())
            made, = os.listdir(folder)
            self.assertTrue(made.startswith("LinuxRecover-"))
            self.assertTrue(os.path.exists(os.path.join(folder, made, "recovered/readme.txt")))
            self.assertFalse(os.path.exists(os.path.join(folder, made, "recovered/big.bin")))

    def test_whole_disk_images(self):
        """One partition is found by itself; with two, the person chooses."""
        mib = 1 << 20
        with open(os.path.join(IMAGES, "ext4.img"), "rb") as f:
            part = f.read()
        size = len(part) // 512
        entry = lambda kind, first: struct.pack("<4xB3xII", kind, first, size)
        with tempfile.TemporaryDirectory() as folder:
            for count in (1, 2):
                table = b"".join(entry(0x83, 2048 + i * size) for i in range(count))
                disk = os.path.join(folder, f"disk{count}.img")
                with open(disk, "wb") as f:
                    f.write((bytes(446) + table).ljust(510, b"\0") + b"\x55\xaa")
                    f.write(bytes(mib - 512) + part * count)
            errors = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()) as out, \
                    contextlib.redirect_stderr(errors):
                self.assertEqual(main(["list", os.path.join(folder, "disk1.img")]), 0)
                self.assertIn("/big.bin", out.getvalue())
                self.assertEqual(main(["list", os.path.join(folder, "disk2.img")]), 1)
                second = str(mib + len(part))
                self.assertIn(second, errors.getvalue())
                self.assertEqual(main(["list", os.path.join(folder, "disk2.img"),
                                       "--offset", second]), 0)
            # Menu: image, folder, second image, second partition.
            answers = iter(["1", folder, "2", "2", "ext4", "n", "*.png", "n", folder])
            with mock.patch("builtins.input", lambda _: next(answers)), \
                    mock.patch("linux_recover.guide.list_disks", lambda: []), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main([]), 0)

    def check_image(self, name, setup=None):
        """Save into an image, then read the files back out of it."""
        source = os.path.join(IMAGES, "ext4.img")
        with tempfile.TemporaryDirectory() as folder:
            image = os.path.join(folder, name)
            if setup:
                with open(image, "wb") as f:
                    f.truncate(48 << 20)
                subprocess.run([*setup, image], check=True, stdout=subprocess.DEVNULL)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["recover", source, image]), 0)
            mount = os.path.join(folder, "m")
            os.mkdir(mount)
            subprocess.run(["mount", "-o", "loop,ro", image, mount], check=True)
            try:
                made, = [n for n in os.listdir(mount) if n.startswith("LinuxRecover-")]
                with open(os.path.join(IMAGES, "ext4.json")) as f:
                    truth = json.load(f)
                for path, entry in truth["deleted"].items():
                    if entry["type"] == "file":
                        with open(os.path.join(mount, made) + "/recovered" + path, "rb") as f:
                            self.assertEqual(hashlib.sha256(f.read()).hexdigest(),
                                             entry["sha256"], path)
            finally:
                subprocess.run(["umount", mount], check=True)

    @unittest.skipUnless(os.geteuid() == 0, "needs root, to mount images")
    def test_save_to_images(self):
        self.check_image("new.img")
        self.check_image("old.img", ["mkfs.ext4", "-q"])
        with open("/proc/filesystems") as f:
            has_fat = "\tvfat\n" in f.read()
        if has_fat and shutil.which("mkfs.vfat"):
            self.check_image("fat.img", ["mkfs.vfat"])

    @unittest.skipIf(os.geteuid() == 0, "for ordinary users")
    def test_new_image_without_root(self):
        with tempfile.TemporaryDirectory() as folder:
            image = os.path.join(folder, "new.img")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["recover", os.path.join(IMAGES, "ext4.img"), image]), 0)
            self.assertEqual(os.listdir(folder), ["new.img"])
            with ReadOnlyDevice(image) as device:
                fs = ExtFS(device)
                names = {n for _, _, _, n in fs.dir_entries(fs.read_block(
                    fs.block_map(fs.inode(2)).runs[0][1]))}
            self.assertTrue(any(n.startswith(b"LinuxRecover-") for n in names), names)

    def test_source_is_refused_as_destination(self):
        source = os.path.join(IMAGES, "ext4.img")
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(main(["recover", source, source]), 1)
        self.assertIn("being recovered", errors.getvalue())

    def test_type_is_detected_or_chosen(self):
        def info(name, *extra):
            with contextlib.redirect_stdout(io.StringIO()) as out, \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["info", os.path.join(IMAGES, name + ".img"), *extra]), 0)
            return out.getvalue()
        for name in ("ext2", "ext3", "ext4", "ext4-nocsum"):
            self.assertIn(f"Filesystem:  {name[:4]} (detected)", info(name))
        as_ext2 = info("ext3", "--type", "ext2")
        self.assertIn("ext2 (chosen by you)", as_ext2)
        self.assertIn("Journal:     none", as_ext2)
        self.assertIn("Journal:     none", info("ext2", "--type", "ext3"))

    def test_match(self):
        out, _ = self.run_tool("ext4", "--match", "/project/src")
        names = [n for _, _, files in os.walk(out + "/recovered") for n in files]
        self.assertEqual(sorted(names), ["data.bin", "main.txt"])

    def test_by_type_matches_originals(self):
        for name, least in (("ext2", 7), ("ext3-old", 6), ("ext4-old", 6), ("fat32", 0),
                            ("ntfs", 0), ("btrfs", 0), ("xfs", 0), ("hfsplus", 4)):
            with self.subTest(name):
                out, truth = self.run_tool(name, "--by-type")
                sums = {e["sha256"] for e in truth["deleted"].values() if "sha256" in e}
                with open(out + "/report.json") as f:
                    rows = json.load(f)["found_by_type"]
                good = 0
                for row in rows:
                    with open(os.path.join(out, row["saved_as"]), "rb") as f:
                        good += hashlib.sha256(f.read()).hexdigest() in sums
                self.assertEqual(good, len(rows), "a file was saved with wrong contents")
                self.assertGreaterEqual(good, least)


if __name__ == "__main__":
    unittest.main()
