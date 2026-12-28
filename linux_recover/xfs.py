# SPDX-License-Identifier: GPL-2.0-or-later
"""Read XFS and find deleted files on it.

Deleting a file wipes its size and type from its inode, but the list of its
pieces is only marked as empty, so it can still be read. Folders keep the name
and most of the inode number of a removed entry. Older copies of inodes, with
their sizes, are in the log. When all 64 inodes of a group are free, the group
itself becomes free space, so free space is searched for old tables too.
"""

import stat
import struct
from collections import defaultdict

from .fsbase import (LOST, SAVED, BlockMap, DeletedFile, Filesystem, FsError, UsedRanges,
                     in_order)
from .xfslog import logged_inodes

CORE = 176                  # bytes before the data part of an inode
FOLDER_TYPES = {1: stat.S_IFREG, 2: stat.S_IFDIR, 3: stat.S_IFCHR, 4: stat.S_IFBLK,
                5: stat.S_IFIFO, 6: stat.S_IFSOCK, 7: stat.S_IFLNK}
LOCAL, EXTENTS, TREE = 1, 2, 3
BIG_TIME, MANY_EXTENTS = 1 << 3, 1 << 4
PIECE = 1 << 20


class Core:
    """The fixed part of an inode, from the disk or, with order "<", from the log."""

    def __init__(self, data, order=">"):
        self.mode, _, self.format = struct.unpack_from(order + "HBB", data, 2)
        self.links, = struct.unpack_from(order + "I", data, 16)
        self.size, = struct.unpack_from(order + "Q", data, 56)
        self.fork_at = data[82] * 8
        self.flags, self.generation = struct.unpack_from(order + "HI", data, 90)
        self.flags2, = struct.unpack_from(order + "Q", data, 120)
        self.number, = struct.unpack_from(order + "Q", data, 152)
        if self.flags2 & MANY_EXTENTS:
            self.extents, = struct.unpack_from(order + "Q", data, 24)
        else:
            self.extents, = struct.unpack_from(order + "I", data, 76)
        self.modified, self.changed = (self._time(data, at, order) for at in (40, 48))
        self.type = stat.S_IFMT(self.mode)

    def _time(self, data, at, order):
        if self.flags2 & BIG_TIME:
            return struct.unpack_from(order + "Q", data, at)[0] // 10**9 - (1 << 31)
        return struct.unpack_from(order + "i", data, at)[0]


class Old:
    """What is known about one deleted inode."""

    def __init__(self):
        self.core = None            # the last good copy
        self.runs = []              # possible lists of pieces, best first
        self.local = None           # contents kept in the inode itself
        self.deleted_at = None


class Xfs(Filesystem):
    def __init__(self, device, use_backup=False):
        super().__init__(device)
        sb = device.read(0, 512)
        if sb[:4] != b"XFSB" and use_backup:
            sb = self._backup()
        if sb[:4] != b"XFSB":
            raise FsError("not an XFS filesystem")
        self.fs_type = "xfs"
        self.block_size, blocks = struct.unpack_from(">IQ", sb, 4)
        self.log_start, self.root = struct.unpack_from(">QQ", sb, 48)
        self.group_blocks, self.groups = struct.unpack_from(">II", sb, 84)
        self.log_blocks, version, self.sector, self.inode_size = struct.unpack_from(
            ">IHHH", sb, 96)
        self.label = sb[108:120].rstrip(b"\0 ").decode("utf-8", "replace")
        self.per_block_log, self.group_log = sb[123], sb[124]
        self.folder_size = self.block_size << min(sb[192], 7)
        if version & 15 != 5:
            raise FsError("this XFS uses the old version 4 layout, which cannot be read")
        incompat, = struct.unpack_from(">I", sb, 216)
        self.sparse_inodes = bool(incompat & 2)
        self.identity = sb[248:264] if incompat & 4 else sb[32:48]
        self.end_block = blocks
        if not 512 <= self.block_size <= 65536 or not self.group_blocks or not self.groups \
                or self.inode_size not in (512, 1024, 2048) \
                or not 512 <= self.sector <= 32768 \
                or (self.groups - 1) * self.group_blocks >= blocks:
            raise FsError("the XFS superblock is damaged")
        self._used = None
        self._free = []

    def _backup(self):
        """Every group starts with a copy. Look for the second one."""
        for at in range(1 << 20, min(self.dev.size - 512, 1 << 31), 1 << 20):
            for skip in (0, *range(4096, 1 << 20, 4096)):
                try:
                    sb = self.dev.read(at + skip, 512)
                except EOFError:
                    return b""
                if sb[:4] == b"XFSB":
                    size, = struct.unpack_from(">I", sb, 4)
                    group, = struct.unpack_from(">I", sb, 84)
                    if size * group == at + skip:
                        self.warnings.append("the first sector is damaged; its spare copy "
                                             "was used")
                        return sb
        return b""

    @classmethod
    def probe(cls, device):
        fs = cls(device)
        return fs.fs_type, fs.label, fs.size

    def info(self):
        return [("Groups", f"{self.groups} of {self.group_blocks} blocks"),
                ("Log", f"{self.log_blocks} blocks")]

    # -- numbers -----------------------------------------------------------

    def linear(self, block):
        """A block number as XFS writes it, made into a plain one."""
        return (block >> self.group_log) * self.group_blocks + (
            block & (1 << self.group_log) - 1)

    def inode_place(self, number):
        block, index = number >> self.per_block_log, number & (1 << self.per_block_log) - 1
        return self.linear(block) * self.block_size + index * self.inode_size

    def inode_number(self, block, index):
        group, inside = divmod(block, self.group_blocks)
        return (group << self.group_log | inside) << self.per_block_log | index

    def _is_inode(self, data, number):
        return data[:2] == b"IN" and data[160:176] == self.identity and \
            struct.unpack_from(">Q", data, 152)[0] == number

    # -- space -------------------------------------------------------------

    def _leaves(self, group, root, magic):
        """Yield the leaves of a tree that lives inside one group."""
        queue, seen = [root], set()
        while queue:
            block = queue.pop()
            if block in seen or block >= self.group_blocks:
                continue
            seen.add(block)
            data = self.read_blocks(group * self.group_blocks + block, 1)
            if data[:4] != magic:
                self.warnings.append("part of the XFS tables is damaged")
                continue
            level, count = struct.unpack_from(">HH", data, 4)
            if level == 0:
                yield data, count
                continue
            key = 8 if magic == b"AB3B" else 4
            room = (self.block_size - 56) // (key + 4)
            queue.extend(struct.unpack_from(f">{min(count, room)}I", data, 56 + room * key))

    def _load_space(self):
        used = []
        for group in range(self.groups):
            base = group * self.group_blocks
            size = min(self.group_blocks, self.end_block - base)
            head = self.dev.read(base * self.block_size + self.sector, 64)
            if head[:4] != b"XAGF":
                raise FsError("the XFS list of free space cannot be read")
            free = []
            for data, count in self._leaves(group, struct.unpack_from(">I", head, 16)[0], b"AB3B"):
                for i in range(min(count, (self.block_size - 56) // 8)):
                    start, n = struct.unpack_from(">II", data, 56 + 8 * i)
                    if n and start + n <= size:
                        free.append((start, start + n))
            at = 0
            for start, end in sorted(free):
                used.append((base + at, base + start))
                at = max(at, end)
                self._free.append((base + start, base + end))
            used.append((base + at, base + size))
        self._used = UsedRanges((a, b) for a, b in used if b > a)
        self._free.sort()

    def group_bits(self, group):
        if self._used is None:
            self._load_space()
        first = group * self.group_size
        return self._used.bits(first, min(self.group_size, self.end_block - first))

    # -- lists of pieces ---------------------------------------------------

    def _runs(self, data, limit=None, joined=False):
        """Read extents until one makes no sense. With `joined`, allow no gaps."""
        runs, end = [], 0
        for at in range(0, len(data) - 15, 16):
            if limit is not None and len(runs) >= limit:
                break
            a, b = struct.unpack_from(">QQ", data, at)
            logical = a >> 9 & (1 << 54) - 1
            block = self.linear((a & 0x1FF) << 43 | b >> 21)
            count = b & (1 << 21) - 1
            if not count or logical < end or joined and logical != end \
                    or not self.valid_run(block, count):
                break
            runs.append((logical, block, count, bool(a >> 63)))
            end = logical + count
        return runs

    def _tree_runs(self, fork):
        """The pieces of an existing file that has too many for its inode."""
        level, count = struct.unpack_from(">HH", fork)
        room = (len(fork) - 4) // 16
        blocks = struct.unpack_from(f">{min(count, room)}Q", fork, 4 + room * 8)
        runs, seen = [], set()
        queue = list(reversed(blocks))
        while queue:
            block = self.linear(queue.pop())
            if block in seen or not self.valid_run(block, 1):
                continue
            seen.add(block)
            data = self.read_blocks(block, 1)
            if data[:4] != b"BMA3":
                continue
            level, count = struct.unpack_from(">HH", data, 4)
            if level == 0:
                runs += self._runs(data[72:], count)
            else:
                room = (self.block_size - 72) // 16
                queue.extend(reversed(struct.unpack_from(
                    f">{min(count, room)}Q", data, 72 + room * 8)))
        return runs

    # -- folders -----------------------------------------------------------

    def _short_folder(self, data):
        """Yield (inode, name, type) of a folder kept in its inode."""
        if len(data) < 6:
            return
        count, wide = data[0], data[1]
        width = 8 if wide else 4
        at = 2 + width
        for _ in range(count or wide):
            if at + 3 > len(data):
                return
            n = data[at]
            end = at + 3 + n + 1 + width
            if not n or end > len(data):
                return
            yield (int.from_bytes(data[end - width:end], "big"), data[at + 3:at + 3 + n],
                   data[at + 3 + n])
            at = end

    def _short_leftovers(self, data):
        """Yield what may be entries in the unused part of such an inode."""
        for at in range(len(data) - 8):
            n = data[at]
            end = at + 3 + n + 1 + 4
            if n and end <= len(data) and not data[at + 2] & 7:
                name, kind = data[at + 3:at + 3 + n], data[at + 3 + n]
                if 0 < kind < 8 and b"\0" not in name and b"/" not in name:
                    yield int.from_bytes(data[end - 4:end], "big"), name, kind
                    if end + 4 <= len(data):
                        number = int.from_bytes(data[end - 4:end + 4], "big")
                        if number >> 32:
                            yield number, name, kind

    def _entries(self, data):
        """Yield (inode, name, type, removed) from one block of a folder.

        Removing an entry overwrites the upper half of the inode number, so
        only the lower half is given.
        """
        end = len(data)
        if data[:4] == b"XDB3":
            count, = struct.unpack_from(">I", data, end - 8)
            end -= 8 + 8 * min(count, (end - 72) // 8)
        at = 64
        while at + 16 <= end:
            if data[at:at + 2] == b"\xff\xff":
                size, = struct.unpack_from(">H", data, at + 2)
                if size < 8 or size % 8 or at + size > end:
                    size = end - at
                yield from self._removed(data, at, at + size)
                at += size
                continue
            number, n = struct.unpack_from(">QB", data, at)
            size = -(-(8 + 1 + n + 1 + 2) // 8) * 8
            if not n or at + size > end:
                break
            yield number, data[at + 9:at + 9 + n], data[at + 9 + n], False
            at += size

    @staticmethod
    def _removed(data, start, end):
        at = start
        while at + 16 <= end:
            n = data[at + 8]
            size = -(-(8 + 1 + n + 1 + 2) // 8) * 8
            name, kind = data[at + 9:at + 9 + n], data[at + 9 + n:at + 10 + n]
            if n and at + size <= end and b"\0" not in name and b"/" not in name \
                    and 0 < kind[0] < 8 and struct.unpack_from(
                        ">H", data, at + size - 2)[0] % 8 == 0:
                yield int.from_bytes(data[at + 4:at + 8], "big"), name, kind[0], True
                at += size
            else:
                at += 8

    def _folder_blocks(self, runs):
        """The parts of a folder that hold names, not its search tables."""
        limit, step = (1 << 35) // self.block_size, self.folder_size // self.block_size
        for logical, block, count, _ in runs:
            if logical >= limit:
                return
            for i in range(0, count - step + 1, step):
                data = self.read_blocks(block + i, step)
                if data[:4] in (b"XDB3", b"XDD3"):
                    yield data

    # -- deleted files -----------------------------------------------------

    def _inode_groups(self):
        """Yield (first inode, mask of the free ones) for each group of 64."""
        for group in range(self.groups):
            base = group * self.group_blocks
            head = self.dev.read(base * self.block_size + 2 * self.sector, 64)
            if head[:4] != b"XAGI":
                self.warnings.append(f"the inode tables of group {group} are damaged")
                continue
            for data, count in self._leaves(group, struct.unpack_from(">I", head, 20)[0], b"IAB3"):
                for i in range(min(count, (self.block_size - 56) // 16)):
                    start, holes, free = struct.unpack_from(">IH2xQ", data, 56 + 16 * i)
                    if self.sparse_inodes and holes:
                        for bit in range(16):
                            if holes >> bit & 1:
                                free |= 0xF << 4 * bit
                    first = group << self.group_log + self.per_block_log | start
                    yield first, free

    def _sweep(self, progress):
        """Yield (block, data) for free blocks that look like old tables."""
        total, done = sum(b - a for a, b in self._free), 0
        step = max(PIECE // self.block_size, 1)
        extra = self.folder_size // self.block_size - 1
        bs = self.block_size
        for start, end in self._free:
            for block in range(start, end, step):
                n = min(step, end - block)
                if progress:
                    progress("free", done, total)
                done += n
                data = self.read_blocks(block, min(n + extra, end - block))
                for i in range(n):
                    head = data[i * bs:i * bs + 4]
                    if head[:2] == b"IN" or head == b"BMA3":
                        yield block + i, data[i * bs:(i + 1) * bs]
                    elif head in (b"XDB3", b"XDD3"):
                        yield block + i, data[i * bs:i * bs + self.folder_size]

    def scan(self, progress=None):
        if self._used is None:
            self._load_space()
        self._old = old = defaultdict(Old)      # (inode, generation) -> Old
        live, folders = {}, {}
        # Names are kept as (inode or its lower half, folder, name, type).
        names, leftovers = {}, []

        def fork_of(core, data):
            return data[CORE:CORE + core.fork_at if core.fork_at else self.inode_size]

        def freed(number, data):
            core = Core(data)
            fork = data[CORE:self.inode_size]
            wiped = not core.mode
            known = old[number, core.generation - 1 & 0xFFFFFFFF if wiped else core.generation]
            if wiped:
                known.deleted_at = core.changed
                known.runs.append(self._runs(fork, joined=True))
                known.local = fork
            elif core.links:
                self._remember(known, core, fork_of(core, data))
            leftovers.append((number, fork))

        groups = list(self._inode_groups())
        for i, (first, free) in enumerate(groups):
            if progress:
                progress("inodes", i * 64, len(groups) * 64)
            per_block = 1 << self.per_block_log
            for part in range(0, 64, per_block):
                try:
                    data = self.dev.read(self.inode_place(first + part),
                                         min(64, per_block) * self.inode_size)
                except EOFError:
                    continue
                for j in range(min(64, per_block)):
                    number = first + part + j
                    inode = data[j * self.inode_size:(j + 1) * self.inode_size]
                    if not self._is_inode(inode, number):
                        continue
                    if free >> part + j & 1:
                        if any(inode[4:16]) or any(inode[32:56]):
                            freed(number, inode)
                        continue
                    core = Core(inode)
                    live[number] = core.generation
                    if core.type == stat.S_IFDIR:
                        folders[number] = core, inode

        for i, (number, (core, inode)) in enumerate(folders.items()):
            if progress:
                progress("folders", i, len(folders))
            fork = fork_of(core, inode)
            if core.format == LOCAL:
                for child, name, _ in self._short_folder(fork[:core.size]):
                    names[child] = number, name
                leftovers.append((number, fork))
                continue
            runs = self._runs(fork, core.extents) if core.format == EXTENTS else \
                self._tree_runs(fork)
            for data in self._folder_blocks(runs):
                for child, name, kind, removed in self._entries(data):
                    if removed:
                        leftovers.append((number, [(child, name, kind)]))
                    elif name not in (b".", b".."):
                        names[child] = number, name

        trees = defaultdict(list)       # inode -> [(age, runs)]
        for block, data in self._sweep(progress):
            if data[:2] == b"IN":
                for i in range(1 << self.per_block_log):
                    inode = data[i * self.inode_size:(i + 1) * self.inode_size]
                    number = self.inode_number(block, i)
                    if self._is_inode(inode, number) and any(inode[32:56]):
                        freed(number, inode)
            elif data[:4] == b"BMA3":
                if data[40:56] == self.identity and data[4:6] == b"\0\0":
                    count, age = struct.unpack_from(">H24xQ", data, 6)
                    owner, = struct.unpack_from(">Q", data, 56)
                    trees[owner].append((age, self._runs(data[72:], count)))
            elif data[24:40] == self.identity:
                owner, = struct.unpack_from(">Q", data, 40)
                leftovers.append((owner, [e[:3] for e in self._entries(data)]))

        logged = []                     # names, oldest first
        for number, core_data, kind, fork in logged_inodes(self, progress):
            core = Core(core_data, "<")
            if core.type == stat.S_IFDIR and kind == "local":
                logged += [(child, number, name, t) for child, name, t in
                           self._short_folder(fork)]
            if live.get(number) == core.generation or not core.mode:
                continue
            known = old[number, core.generation]
            if core.links:
                self._remember(known, core, fork if kind == "local" else None,
                               self._runs(fork) if kind == "extents" else None)
            else:
                known.deleted_at = core.changed
                if known.core is None and core.size:
                    known.core = core

        for (number, _), known in old.items():
            if trees.get(number):
                known.runs.append(self._merge(trees[number]))
        found = self._match_names(names, leftovers, logged)
        items = [self._item(key, known, found.get(key[0]),
                            *self._path(key[0], found, names, folders)) for key, known in old.items()]
        items = [i for i in items if i]
        self.rate(sorted(items, key=lambda i: -(i.deleted_at or i.modified_at or 0)))
        return in_order(items)

    def _remember(self, known, core, fork, runs=None):
        """Keep a copy of an inode from before it was deleted. The last one wins."""
        known.core = core
        if core.format == LOCAL and fork is not None:
            known.local = fork[:core.size]
        elif core.format == EXTENTS and runs is None and fork is not None:
            runs = self._runs(fork, core.extents)
        if runs:
            known.runs.insert(0, runs)

    @staticmethod
    def _merge(parts):
        """Join the pieces from several table blocks, newest first."""
        chosen = []
        for _, runs in sorted(parts, key=lambda p: -p[0]):
            for run in runs:
                if all(run[0] + run[2] <= l or l + n <= run[0] for l, _, n, _ in chosen):
                    chosen.append(run)
        return sorted(chosen)

    def _match_names(self, names, leftovers, logged):
        """inode -> (folder, name, type) for deleted inodes. The last name wins.

        A new file may have taken the number of a deleted one, so the name the
        number has now is never used.
        """
        by_half = defaultdict(set)
        for number, _ in self._old:
            by_half[number & 0xFFFFFFFF].add(number)
        types = {n: k.core.type for (n, _), k in self._old.items() if k.core and k.core.type}
        found = {}

        def add(child, folder, name, kind):
            for number in by_half.get(child & 0xFFFFFFFF, ()):
                if child >> 32 and child != number or number == folder \
                        or names.get(number) == (folder, name):
                    continue
                if types.get(number, FOLDER_TYPES[kind]) == FOLDER_TYPES[kind]:
                    found[number] = folder, name, kind

        for folder, entries in leftovers:
            if isinstance(entries, bytes):
                entries = self._short_leftovers(entries)
            for child, name, kind in entries:
                if kind in FOLDER_TYPES and name not in (b".", b".."):
                    add(child, folder, name, kind)
        for child, folder, name, kind in logged:
            if kind in FOLDER_TYPES:
                add(child, folder, name, kind)
        return found

    def _path(self, number, found, names, folders):
        parts, seen = [], set()
        while number != self.root:
            # Above the file itself, a folder that exists now is that folder.
            where = names.get(number) if parts and number in folders else found.get(number)
            if number in seen or not where:
                return b"/".join(reversed(parts)) or None, False
            seen.add(number)
            number, name = where[:2]
            parts.append(name)
        return b"/" + b"/".join(reversed(parts)), True

    def _item(self, key, known, named, path, complete):
        number, generation = key
        core = known.core
        kind = core.type if core else FOLDER_TYPES.get(named[2] if named else 0, stat.S_IFREG)
        item = DeletedFile(number, generation, kind, LOST, None, path, complete,
                           known.deleted_at, core.modified if core else None,
                           "log" if core else "inode")
        if core:
            item.mode = core.mode & 0o7777
        if kind == stat.S_IFDIR:
            item.data = b""
            return item
        if kind not in SAVED:
            return item
        size = core.size if core else None
        item.size = size
        if kind == stat.S_IFLNK and known.local and (core is None or core.format == LOCAL):
            item.data = known.local[:size].split(b"\0")[0]
            item.size = len(item.data)
            return item
        if size == 0:
            item.data = b""
            return item
        if core and core.flags & 1:
            item.note, item.unsupported = "on a separate realtime disk", True
            return item
        lists = [r for r in known.runs if r]
        if not lists:
            if path is None and core is None:
                return None             # an empty inode with nothing to say
            item.note = "an empty file, or one whose place is not recorded any more"
            return item
        if size is None:
            self._guess_size(item, lists)
            return item
        need = -(-size // self.block_size)
        best = max(lists, key=lambda runs: sum(
            min(c, need - l) for l, _, c, _ in runs if l < need))
        item.map = bmap = BlockMap()
        have = 0
        for logical, block, count, unwritten in best:
            if logical < need:
                bmap.damaged |= logical > have and core.format == TREE
                count = min(count, need - logical)
                bmap.add(logical, block, count, unwritten)
                have = logical + count
        bmap.damaged |= have < need
        return item

    def _guess_size(self, item, lists):
        """Without a size, the file ends where the zeros at its end begin."""
        runs = max(lists, key=lambda runs: sum(r[2] for r in runs))
        while runs and runs[-1][3]:
            runs = runs[:-1]            # reserved, never written
        if not runs:
            return
        item.map = BlockMap()
        for run in runs:
            item.map.add(*run)
        logical, block, count, _ = runs[-1]
        last = self.read_blocks(block + count - 1, 1).rstrip(b"\0")
        item.size = (logical + count - 1) * self.block_size + len(last)
        item.note = "its size was worked out from its contents"
