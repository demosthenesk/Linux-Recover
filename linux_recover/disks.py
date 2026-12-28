# SPDX-License-Identifier: GPL-2.0-or-later
"""List the disks that can be scanned and the disks that files can be saved to."""

import json
import os
import subprocess
import time
from dataclasses import dataclass, field

from .device import writable_mounts
from .formats import LSBLK_TYPES

SAVE_TO = ("ext2", "ext3", "ext4", "vfat", "exfat", "ntfs", "xfs", "btrfs", "f2fs")
# NAME makes lsblk nest partitions under their disk.
FIELDS = "NAME,PATH,TYPE,SIZE,FSTYPE,LABEL,MODEL,MOUNTPOINTS,FSAVAIL,RO,ROTA,DISC-GRAN,HOTPLUG"


@dataclass
class Disk:
    path: str
    size: int
    fstype: str
    label: str
    model: str
    drive: str                      # the physical disk it is on
    free: int | None = None
    mounts: list = field(default_factory=list)
    ssd: bool = False               # solid state, so TRIM may erase deleted data
    writable: list = field(default_factory=list)    # where it is mounted read-write

    @property
    def is_system(self):
        return "/" in self.mounts

    @property
    def can_scan(self):
        return self.fstype in LSBLK_TYPES and not self.writable

    @property
    def problem(self):
        """Why it cannot be scanned, and what to do about it."""
        if self.fstype not in LSBLK_TYPES:
            return f"not a type that can be scanned ({self.fstype or 'unknown'})"
        if self.is_system and self.writable:
            return "this system is running from it; start from a live USB to scan it"
        if self.writable:
            return f"mounted read-write; first run: sudo umount {self.path}"
        return ""


def parse(tree, writable=writable_mounts):
    disks = []

    def walk(node, drive, model):
        if node["type"] == "disk":
            drive, model = node["path"], (node.get("model") or "").strip()
        children = node.get("children") or []
        fstype = node.get("fstype") or ""
        skip = node["type"] == "rom" or fstype == "squashfs" or not int(node.get("size") or 0) \
            or node["path"].startswith(("/dev/zram", "/dev/ram"))
        if not skip and (fstype or not children) and not (node["type"] == "loop" and not fstype):
            free = node.get("fsavail")
            disks.append(Disk(node["path"], int(node["size"]), fstype, node.get("label") or "",
                              model, drive or node["path"],
                              int(free) if free is not None else None,
                              [m for m in node.get("mountpoints") or [] if m],
                              not node.get("rota", True) and bool(int(
                                  node.get("disc-gran") or 0)),
                              writable(node["path"])))
        for child in children:
            walk(child, drive, model)
    for node in tree["blockdevices"]:
        walk(node, "", "")
    # A mirrored or mapped disk is listed once under each of its parents.
    return list({d.path: d for d in disks}.values())


def list_disks():
    done = subprocess.run(["lsblk", "--json", "-b", "-o", FIELDS], check=True,
                          capture_output=True, text=True)
    return parse(json.loads(done.stdout))


def destinations(disks, source):
    """Disks that files can be saved to, never the one being recovered.

    Returns (disk, folder, same_drive). `folder` is None for a disk that is not
    mounted. Other drives come first, then mounted ones, then the emptiest.
    """
    real = os.path.realpath(source)
    drive = next((d.drive for d in disks if os.path.realpath(d.path) == real), None)
    found = []
    for disk in disks:
        if os.path.realpath(disk.path) == real:
            continue
        folders = [m for m in disk.writable if not m.startswith(("/boot", "/snap", "/var/snap"))]
        if folders and disk.free:
            found.append((disk, min(folders, key=len), disk.drive == drive))
        elif not disk.mounts and disk.fstype in SAVE_TO:
            found.append((disk, None, disk.drive == drive))
    return sorted(found, key=lambda f: (f[2], f[1] is None, -(f[0].free or f[0].size)))


def new_folder(parent):
    """A folder name for one recovery, so that any folder can be chosen."""
    return os.path.join(parent, time.strftime("LinuxRecover-%Y-%m-%d-%H%M%S"))
