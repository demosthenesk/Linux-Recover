#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Build test images with known deletions. Needs root, to mount them.

    sudo python3 tests/make_images.py OUTPUT_FOLDER

Each image NAME.img gets a NAME.json listing every file that was deleted and
every file that was kept, with sizes and SHA-256 sums. The files are deleted by
the running kernel, so the images look like real ones. Without names after the
folder, every image that this system can mount is made.
"""

import hashlib
import io
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib

MIB = 1024 * 1024

# name: (size in MiB, command that formats it, mount options, scenario)
EXT = ["mkfs.ext4", "-q", "-F", "-L", "recover-test"]
FAT = ["mkfs.vfat", "-n", "RECOVER"]
FAT_MOUNT = "-t vfat -o iocharset=utf8"
IMAGES = {
    "ext2": (64, [*EXT, "-t", "ext2"], "", "normal"),
    "ext2-classic": (64, [*EXT, "-t", "ext2"], "", "debugfs"),
    "ext3": (64, [*EXT, "-t", "ext3", "-J", "size=8"], "", "normal"),
    "ext3-1k": (64, [*EXT, "-t", "ext3", "-b", "1024", "-I", "128", "-J", "size=8"], "", "normal"),
    "ext4": (64, [*EXT, "-J", "size=8"], "", "normal"),
    "ext4-1k": (64, [*EXT, "-b", "1024", "-J", "size=8"], "", "normal"),
    "ext4-nocsum": (64, [*EXT, "-O", "^metadata_csum,^64bit", "-J", "size=8"], "", "normal"),
    "ext4-inline": (64, [*EXT, "-O", "inline_data", "-J", "size=8"], "", "normal"),
    "ext4-reused": (64, [*EXT, "-J", "size=8"], "", "reused"),
    "ext3-old": (64, [*EXT, "-t", "ext3", "-J", "size=4"], "", "old"),
    "ext4-old": (64, [*EXT, "-J", "size=4"], "", "old"),
    "ext4-unclean": (64, [*EXT, "-J", "size=8"], "", "unclean"),
    "fat12": (15, [*FAT, "-F", "12", "-s", "8"], FAT_MOUNT, "normal"),
    "fat16": (64, [*FAT, "-F", "16"], FAT_MOUNT, "normal"),
    "fat32": (64, [*FAT, "-F", "32", "-s", "1"], FAT_MOUNT, "normal"),
    "fat32-reused": (64, [*FAT, "-F", "32", "-s", "1"], FAT_MOUNT, "reused"),
    "exfat": (64, ["mkfs.exfat", "-q", "-L", "RECOVER"], "-t exfat", "normal"),
    "exfat-reused": (64, ["mkfs.exfat", "-q", "-L", "RECOVER"], "-t exfat", "reused"),
    "ntfs": (64, ["mkfs.ntfs", "-q", "-F", "-Q", "-L", "RECOVER"], "-t ntfs3", "normal"),
    "ntfs-fuse": (64, ["mkfs.ntfs", "-q", "-F", "-Q", "-L", "RECOVER"], "-t ntfs-3g", "normal"),
    "ntfs-reused": (64, ["mkfs.ntfs", "-q", "-F", "-Q", "-L", "RECOVER"], "-t ntfs3", "reused"),
    "btrfs": (256, ["mkfs.btrfs", "-q", "-L", "recover"], "-o nodiscard", "normal"),
    "btrfs-single": (256, ["mkfs.btrfs", "-q", "-m", "single", "-n", "4096", "-L", "recover"],
                     "-o nodiscard", "normal"),
    "btrfs-zlib": (256, ["mkfs.btrfs", "-q", "-L", "recover"],
                   "-o nodiscard,compress-force=zlib", "normal"),
    "btrfs-zstd": (256, ["mkfs.btrfs", "-q", "-L", "recover"],
                   "-o nodiscard,compress-force=zstd", "normal"),
    "btrfs-lzo": (256, ["mkfs.btrfs", "-q", "-L", "recover"],
                  "-o nodiscard,compress-force=lzo", "normal"),
    "btrfs-reused": (256, ["mkfs.btrfs", "-q", "-L", "recover"], "-o nodiscard", "reused"),
    "xfs": (320, ["mkfs.xfs", "-q", "-L", "recover"], "", "normal"),
    "xfs-reused": (320, ["mkfs.xfs", "-q", "-L", "recover"], "", "reused"),
    "xfs-old": (320, ["mkfs.xfs", "-q", "-L", "recover"], "", "old"),
    "hfsplus": (64, ["mkfs.hfsplus", "-v", "RECOVER"], "-t hfsplus", "normal"),
    "hfsplus-journal": (64, ["mkfs.hfsplus", "-J", "1m", "-v", "RECOVER"],
                        "-t hfsplus -o force", "journal"),
    "hfsplus-reused": (64, ["mkfs.hfsplus", "-v", "RECOVER"], "-t hfsplus", "reused"),
}


def run(*cmd):
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)


def noise(rng, size):
    return rng.randbytes(size)


def png(rng, width, height):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + \
            struct.pack(">I", zlib.crc32(kind + data))
    rows = b"".join(b"\0" + rng.randbytes(width * 3) for _ in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2,
            0, 0, 0)) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def text(rng, size):
    words = "alpha beta gamma delta αρχείο φάκελος δίσκος recovery journal inode".split()
    out = "This is a made-up test document.\n"
    while len(out.encode()) < size:
        out += rng.choice(words) + rng.choice("  \n")
    return out.encode()


def archive(rng):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        for i in range(3):
            info = zipfile.ZipInfo(f"part{i}.txt", (2026, 1, 1, 0, 0, 0))
            z.writestr(info, text(rng, 9000))
    return buffer.getvalue()


def test_files(rng):
    return {
        "readme.txt": text(rng, 700),
        "tiny.txt": b"tiny",
        "empty.txt": b"",
        "photo one.png": png(rng, 200, 150),
        "Έγγραφα/σημειώσεις.txt": text(rng, 20000),
        "Έγγραφα/report.txt": text(rng, 5000),
        "project/src/main.txt": text(rng, 3000),
        "project/src/deep/data.bin": noise(rng, 300000),
        "project/backup.zip": archive(rng),
        "project/empty folder/": None,
        "big.bin": noise(rng, 6 * MIB + 123),
        "keep/kept.txt": text(rng, 4000),
        "keep/kept.png": png(rng, 100, 100),
        "keep/removed.txt": text(rng, 6000),
    }


def write_tree(root, files):
    for name, data in files.items():
        path = os.path.join(root, name)
        if data is None:
            os.makedirs(path)
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())


def write_fragmented(root, rng):
    """Two files written turn by turn, so that each has many separate pieces."""
    data = {n: noise(rng, 4096 * 400) for n in ("fragments a.bin", "fragments b.bin")}
    handles = {n: open(os.path.join(root, n), "wb") for n in data}
    for pos in range(0, 4096 * 400, 4096):
        for name, f in handles.items():
            f.write(data[name][pos:pos + 4096])
            f.flush()
            os.fsync(f.fileno())
    for f in handles.values():
        f.close()
    return data


SYSTEM = ("/lost+found", "/.journal", "/.journal_info_block")
SYSTEM_FOLDERS = ("System Volume Information", "$RECYCLE.BIN")


def describe(root):
    found = {}
    for folder, dirs, files in os.walk(root):
        for name in dirs + files:
            path = os.path.join(folder, name)
            rel = "/" + os.path.relpath(path, root)
            if rel in SYSTEM or rel.split("/")[1] in SYSTEM_FOLDERS:
                continue
            entry = {"inode": os.lstat(path).st_ino,
                     "type": "folder" if os.path.isdir(path) else "file"}
            if entry["type"] == "file":
                with open(path, "rb") as f:
                    data = f.read()
                entry.update(size=len(data), sha256=hashlib.sha256(data).hexdigest())
            found[rel] = entry
    return found


class Mounted:
    def __init__(self, image, folder, options):
        self.image, self.folder, self.options = image, folder, options.split()

    def __enter__(self):
        run("mount", "-o", "loop,noatime", *self.options, self.image, self.folder)
        return self.folder

    def __exit__(self, *exc):
        run("umount", self.folder)


def delete_with_debugfs(image, before):
    """Delete the way older kernels did, leaving the block pointers and names."""
    doomed = [p for p in before if not p.startswith("/keep") or p == "/keep/removed.txt"]
    commands = [f'rm "{p}"' for p in doomed if before[p]["type"] == "file"]
    folders = [p for p in doomed if before[p]["type"] == "folder"]
    commands += [f'rmdir "{p}"' for p in sorted(folders, key=len, reverse=True)]
    subprocess.run(["debugfs", "-w", "-f", "-", image], input="\n".join(commands), text=True,
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return doomed


def fill_hfs_journal(image):
    """Copy the tables to the journal, where macOS puts every block it changes.

    The Linux driver does not write a journal, so this stands in for macOS.
    """
    with open(image, "r+b") as f:
        f.seek(1024)
        head = f.read(512)
        info, block = struct.unpack_from(">I", head, 12)[0], struct.unpack_from(">I", head, 40)[0]
        f.seek(info * block + 36)
        journal, size = struct.unpack(">QQ", f.read(16))
        tables = b""
        for fork in (192, 272):             # pieces of files, then the catalog
            start, count = struct.unpack_from(">II", head, fork + 16)
            f.seek(start * block)
            data = f.read(count * block)
            tables += b"".join(data[i:i + block] for i in range(0, len(data), block)
                               if any(data[i:i + block]))
        f.seek(journal + 8192)
        f.write(tables[:size - 8192])


def delete(root):
    for name in os.listdir(root):
        path = os.path.join(root, name)
        if "/" + name in (*SYSTEM, "/keep"):
            continue
        shutil.rmtree(path) if os.path.isdir(path) else os.unlink(path)
    os.unlink(os.path.join(root, "keep/removed.txt"))


def build(name, folder):
    size, mkfs, options, scenario = IMAGES[name]
    image = os.path.join(folder, name + ".img")
    rng = random.Random(name)
    if os.path.exists(image):
        os.unlink(image)
    with open(image, "wb") as f:
        f.truncate(size * MIB)
    run(*mkfs, image)
    with tempfile.TemporaryDirectory() as mount:
        with Mounted(image, mount, options) as root:
            # First, because its many syncs would push the rest out of the journal.
            write_fragmented(root, rng)
            write_tree(root, test_files(rng))
            before = describe(root)
        if scenario == "journal":
            fill_hfs_journal(image)
        if scenario == "debugfs":
            delete_with_debugfs(image, before)
        else:
            with Mounted(image, mount, options) as root:
                if scenario == "old":
                    # Push every old copy out of the journal before deleting.
                    for i in range(3000):
                        with open(os.path.join(root, "keep", "churn"), "w") as f:
                            f.write(str(i))
                            f.flush()
                            os.fsync(f.fileno())
                delete(root)
                os.sync()
                if scenario == "reused":
                    write_tree(root, {f"new/{i}.bin": noise(rng, 50000) for i in range(20)})
                    os.sync()
                if scenario == "unclean":
                    # Copied while mounted, like pulling the plug.
                    shutil.copyfile(image, image + ".copy")
                    after = describe(root)
        if scenario == "unclean":
            os.replace(image + ".copy", image)
        else:
            with Mounted(image, mount, options) as root:
                after = describe(root)
    gone = {p: e for p, e in before.items() if p not in after}
    with open(os.path.join(folder, name + ".json"), "w") as f:
        json.dump({"scenario": scenario, "deleted": gone, "kept": after}, f, indent=1,
                  ensure_ascii=False, sort_keys=True)
    print(f"{name}: {len(gone)} deleted, {len(after)} kept")


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    if os.geteuid() != 0:
        sys.exit("This needs root, to mount the images.")
    os.makedirs(sys.argv[1], exist_ok=True)
    for name in sys.argv[2:] or IMAGES:
        try:
            build(name, sys.argv[1])
        except (OSError, subprocess.CalledProcessError) as e:
            print(f"{name}: not made: {e}")


if __name__ == "__main__":
    main()
