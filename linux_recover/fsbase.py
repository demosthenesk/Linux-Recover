# SPDX-License-Identifier: GPL-2.0-or-later
"""What every filesystem reader provides to the rest of the program.

Blocks are numbered from `first_block` up to, not including, `end_block`. Their
size is `block_size`. What a block is depends on the filesystem: a block on
ext, a cluster on FAT and NTFS, and so on.
"""

import stat
from bisect import bisect_right, insort
from collections import OrderedDict
from dataclasses import dataclass, field

GOOD, PARTIAL, LOST = "good", "partial", "lost"
SAVED = (stat.S_IFREG, stat.S_IFDIR, stat.S_IFLNK)
FOREVER = float("inf")


class FsError(Exception):
    """The filesystem cannot be read."""


class BlockMap:
    """Where a file's data is: runs of (logical, physical, count, unwritten)."""

    def __init__(self):
        self.runs = []
        self.meta_blocks = []
        self.damaged = False

    def add(self, logical, physical, count, unwritten=False):
        if self.runs and not unwritten:
            l, p, c, u = self.runs[-1]
            if not u and l + c == logical and p + c == physical:
                self.runs[-1] = (l, p, c + count, u)
                return
        self.runs.append((logical, physical, count, unwritten))

    @property
    def data_blocks(self):
        return sum(r[2] for r in self.runs)


@dataclass
class DeletedFile:
    ino: int                        # with `generation`, identifies the file
    generation: int
    type: int                       # a stat.S_IF... value
    status: str                     # GOOD, PARTIAL or LOST
    size: int | None                # None when the size is not known
    path: bytes | None = None       # None when the name is unknown
    path_complete: bool = False     # False when a parent folder is unknown
    deleted_at: int | None = None
    modified_at: int | None = None
    source: str = "none"            # where its details were found
    note: str = ""
    mode: int = 0                   # permissions, or 0 if there are none
    data: bytes | None = field(default=None, repr=False)     # small files kept in metadata
    map: BlockMap | None = field(default=None, repr=False)   # all others
    unsupported: bool = False       # encrypted, or packed in a way that cannot be read
    decode: object = field(default=None, repr=False)         # reads packed files, see recover.py
    pieces: list | None = field(default=None, repr=False)    # for `decode`

    @property
    def is_dir(self):
        return self.type == stat.S_IFDIR


class Claims:
    """Disjoint block ranges, used to see when two deleted files overlap."""

    def __init__(self):
        self.ranges = []

    def overlap_and_add(self, start, count):
        end, hit = start + count, 0
        i = max(bisect_right(self.ranges, (start, FOREVER)) - 1, 0)
        fresh, pos = [], start
        while i < len(self.ranges) and self.ranges[i][0] < end:
            a, b = self.ranges[i]
            i += 1
            if b <= pos:
                continue
            if a > pos:
                fresh.append((pos, a))
            hit += min(b, end) - max(a, pos)
            pos = min(b, end)
        if pos < end:
            fresh.append((pos, end))
        for item in fresh:
            insort(self.ranges, item)
        return hit


class Filesystem:
    group_size = 32768          # how many blocks one call of group_bits covers
    has_block_lists = False     # ext2 and ext3 only, see carve.py
    guesses_pieces = False      # True if the disk does not say where files continue

    def __init__(self, device):
        self.dev = device
        self.warnings = []
        self.fs_type = self.label = ""
        self.forced = False
        self.block_size = self.first_block = self.end_block = 0
        self._bits = OrderedDict()

    # -- each reader provides these ----------------------------------------

    def group_bits(self, group):
        """Which blocks of a group are in use, as an integer with one bit each."""
        raise NotImplementedError

    def scan(self, progress=None):
        """Return a list of DeletedFile."""
        raise NotImplementedError

    def info(self):
        """More lines for the info command, as (name, text)."""
        return []

    def read_blocks(self, block, count):
        return self.dev.read(block * self.block_size, count * self.block_size)

    # -- shared ------------------------------------------------------------

    @property
    def size(self):
        return (self.end_block - self.first_block) * self.block_size

    @property
    def group_count(self):
        return -(-(self.end_block - self.first_block) // self.group_size)

    def cached_bits(self, group):
        bits = self._bits.get(group)
        if bits is None:
            bits = self._bits[group] = self.group_bits(group)
            if len(self._bits) > 256:
                self._bits.popitem(last=False)
        return bits

    def valid_run(self, physical, count):
        return self.first_block <= physical and count > 0 and physical + count <= self.end_block

    def allocated_in(self, physical, count):
        """How many blocks of this run are in use now."""
        used = 0
        while count > 0:
            group, index = divmod(physical - self.first_block, self.group_size)
            n = min(count, self.group_size - index)
            used += (self.cached_bits(group) >> index & (1 << n) - 1).bit_count()
            physical += n
            count -= n
        return used

    def free_bytes(self):
        total = self.end_block - self.first_block
        return (total - self.allocated_in(self.first_block, total)) * self.block_size

    def rate(self, items):
        """Set the status of each item from its block map. The first claims shared blocks."""
        claims = Claims()
        for item in items:
            if item.unsupported:
                item.status = LOST
                continue
            if item.data is not None or item.type not in SAVED:
                item.status = GOOD
                continue
            bmap = item.map
            if bmap is None:
                continue
            notes = [item.note] if item.note else []
            total = reused = 0
            for _, physical, count, unwritten in bmap.runs:
                total += count
                if unwritten:
                    continue
                taken = self.allocated_in(physical, count)
                overlap = claims.overlap_and_add(physical, count)
                reused += min(count, max(taken, overlap))
            if bmap.damaged:
                notes.append("some block locations are missing")
            if reused:
                notes.append(f"{reused} of {total} blocks reused")
            if not bmap.damaged and not reused:
                item.status = GOOD
            elif total > reused:
                item.status = PARTIAL
            item.note = "; ".join(notes)
        return items


def in_order(items):
    return sorted(items, key=lambda f: (f.path is None, f.path or b"", f.ino))


class UsedRanges:
    """Which blocks are in use, kept as sorted ranges."""

    def __init__(self, ranges):
        self.starts, self.ends = [], []
        for start, end in sorted(ranges):
            if self.ends and start <= self.ends[-1]:
                self.ends[-1] = max(self.ends[-1], end)
            else:
                self.starts.append(start)
                self.ends.append(end)

    def bits(self, first, count):
        """The blocks from `first` on, as an integer with one bit each."""
        out, i = 0, bisect_right(self.ends, first)
        while i < len(self.starts) and self.starts[i] < first + count:
            a, b = max(self.starts[i], first), min(self.ends[i], first + count)
            out |= (1 << b - a) - 1 << a - first
            i += 1
        return out
