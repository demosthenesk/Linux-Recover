# SPDX-License-Identifier: GPL-2.0-or-later
"""Read-only access to a disk image or block device.

This is the only module that opens the source. It opens it with O_RDONLY and
offers no way to write.
"""

import os
import re
import stat


class ReadOnlyDevice:
    def __init__(self, path, offset=0):
        self.path = path
        self.offset = offset
        self.fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        try:
            mode = os.fstat(self.fd).st_mode
            if not (stat.S_ISREG(mode) or stat.S_ISBLK(mode)):
                raise ValueError(f"{path} is not a disk image or a block device")
            self.size = os.lseek(self.fd, 0, os.SEEK_END) - offset
            if offset < 0 or self.size <= 0:
                raise ValueError(f"offset {offset} is outside {path}")
        except BaseException:
            self.close()
            raise

    def read(self, pos, length):
        """Return exactly `length` bytes, or raise EOFError."""
        parts = []
        while length > 0:
            data = os.pread(self.fd, length, self.offset + pos)
            if not data:
                raise EOFError(f"read past the end of {self.path}")
            parts.append(data)
            pos += len(data)
            length -= len(data)
        return b"".join(parts)

    def enter(self, offset):
        """Use only what starts at this offset, such as one partition."""
        if not 0 <= offset < self.size:
            raise ValueError(f"offset {offset} is outside {self.path}")
        self.offset += offset
        self.size -= offset

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def device_numbers(path):
    """The block devices behind a path, including partitions and mappings."""
    st = os.stat(path)
    names = []
    if stat.S_ISBLK(st.st_mode):
        link = f"/sys/dev/block/{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}"
        names.append(os.path.realpath(link))
    else:
        real = os.path.realpath(path)
        for name in os.listdir("/sys/block"):
            try:
                with open(f"/sys/block/{name}/loop/backing_file") as f:
                    if f.read().rstrip("\n") == real:
                        names.append(os.path.realpath(f"/sys/block/{name}"))
            except OSError:
                continue
    numbers, seen = set(), set()
    while names:
        folder = names.pop()
        if folder in seen:
            continue
        seen.add(folder)
        try:
            with open(f"{folder}/dev") as f:
                numbers.add(f.read().strip())
            for entry in os.scandir(folder):
                if entry.name == "holders":
                    names += [os.path.realpath(h.path) for h in os.scandir(entry.path)]
                elif entry.is_dir(follow_symlinks=False) and \
                        os.path.exists(f"{entry.path}/partition"):
                    names.append(entry.path)
        except OSError:
            continue
    return numbers


def writable_mounts(path):
    """Mount points where this disk or image is mounted read-write."""
    try:
        devices = device_numbers(path)
        with open("/proc/self/mountinfo") as f:
            lines = f.read().splitlines()
    except OSError:
        return []
    found = []
    for line in lines:
        fields = line.split()
        # The last field holds the filesystem's own options. A read-only bind
        # mount of a writable filesystem says "ro" only in the earlier field.
        if fields[2] in devices and "rw" in fields[-1].split(","):
            found.append(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), fields[4]))
    return found


def on_source(source, folder):
    """True if `folder` is stored on the disk or partition being recovered."""
    if not stat.S_ISBLK(os.stat(source).st_mode):
        return False
    dev = os.stat(folder).st_dev
    return f"{os.major(dev)}:{os.minor(dev)}" in device_numbers(source)
