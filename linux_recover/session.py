# SPDX-License-Identifier: GPL-2.0-or-later
"""One scan and the recoveries made from it, shared by the command line and the app."""

import os
import stat
from dataclasses import dataclass, field

from .carve import save_carved
from .fsbase import LOST, PARTIAL
from .recover import Destination, good_blocks, recover, space_needed, write_report
from .targets import open_target

TYPES = {stat.S_IFREG: "file", stat.S_IFDIR: "folder", stat.S_IFLNK: "link",
         stat.S_IFIFO: "fifo", stat.S_IFSOCK: "socket", stat.S_IFCHR: "device",
         stat.S_IFBLK: "device"}


@dataclass
class Result:
    shown: str                      # where the files are, in words
    folder: str | None              # the folder, if it can still be opened
    saved: int = 0
    partial: int = 0
    lost: int = 0
    failed: list = field(default_factory=list)      # [(name, reason)]
    by_type: int = 0
    verified: int = 0


def as_dict(item):
    """A deleted file as plain values, for JSON."""
    return {
        "path": os.fsdecode(item.path) if item.path is not None else None,
        "path_complete": item.path_complete, "type": TYPES[item.type], "status": item.status,
        "size": item.size, "deleted_at": item.deleted_at, "modified_at": item.modified_at,
        "inode": item.ino, "generation": item.generation, "source": item.source,
        "note": item.note,
    }


def save(fs, source, items, chosen, target, by_type, progress=None):
    """Save `chosen` out of all `items`, and with `by_type` search free space too."""
    extra = fs.free_bytes() if by_type else 0
    with open_target(target, source, space_needed(fs, chosen), len(chosen), extra) as (
            folder, shown):
        dest = Destination(folder, source)
        rows = recover(fs, chosen, dest, progress)
        carved = save_carved(fs, good_blocks(items), dest, progress) if by_type else []
        write_report(dest, source, rows, carved)
    result = Result(shown, folder if os.path.isdir(folder) else None)
    for row in rows:
        if row["saved_as"]:
            result.saved += 1
            result.partial += row["status"] == PARTIAL
        elif row["status"] == "failed":
            result.failed.append((row["original"] or f"inode {row['inode']}", row["note"]))
    result.lost = sum(i.status == LOST for i in chosen)
    result.by_type, result.verified = len(carved), sum(r["verified"] for r in carved)
    return result


