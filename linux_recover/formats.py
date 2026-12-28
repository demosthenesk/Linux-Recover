# SPDX-License-Identifier: GPL-2.0-or-later
"""Every filesystem type that can be read, and how to recognise each one."""

from .btrfs import Btrfs
from .exfat import ExFat
from .extfs import ExtFS
from .fat import Fat
from .fsbase import FsError
from .hfsplus import HfsPlus
from .ntfs import Ntfs
from .xfs import Xfs

READERS = {
    "ext2": ExtFS, "ext3": ExtFS, "ext4": ExtFS,
    "fat12": Fat, "fat16": Fat, "fat32": Fat, "exfat": ExFat, "ntfs": Ntfs,
    "btrfs": Btrfs, "xfs": Xfs, "hfsplus": HfsPlus,
}
CHOICES = tuple(READERS)
# What lsblk calls the types that can be scanned.
LSBLK_TYPES = ("ext2", "ext3", "ext4", "vfat", "exfat", "ntfs", "btrfs", "xfs", "hfsplus")
NAMES = "ext2/3/4, FAT, exFAT, NTFS, Btrfs, XFS and HFS+"


class Part:
    """A part of a device that starts at an offset."""

    def __init__(self, device, offset):
        self.device, self.offset, self.path = device, offset, device.path
        self.size = device.size - offset

    def read(self, pos, length):
        return self.device.read(self.offset + pos, length)


def probe(device, offset=0):
    """(type, label, size) of the filesystem that starts here, or None."""
    part = Part(device, offset)
    for reader in dict.fromkeys(READERS.values()):
        try:
            return reader.probe(part)
        except (FsError, EOFError):
            continue
    return None


def open_filesystem(device, fs_type=None, superblock=None, block_size=None):
    """Open the filesystem at the start of `device`.

    Without `fs_type` it is detected. A type chosen by hand is tried even if
    the start of the disk is damaged, from the spare copy most types keep.
    """
    if superblock is not None and fs_type is None:
        # Only ext has numbered backup superblocks.
        return ExtFS(device, superblock, block_size)
    if fs_type is None:
        found = probe(device)
        if not found:
            raise FsError(f"no supported filesystem was found here ({NAMES}). If you know "
                          "its type, choose it")
        return READERS[found[0]](device)
    if READERS[fs_type] is ExtFS:
        return ExtFS(device, superblock, block_size, fs_type)
    fs = READERS[fs_type](device, use_backup=True)
    if fs.fs_type != fs_type:
        raise FsError(f"this is {fs.fs_type}, not {fs_type}")
    fs.forced = True
    return fs
