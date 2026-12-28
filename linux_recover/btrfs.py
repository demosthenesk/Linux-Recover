# SPDX-License-Identifier: GPL-2.0-or-later
"""Read Btrfs and find deleted files on it.

Btrfs never changes its tables in place. Each change writes new blocks and
frees the old ones, so earlier versions of the file tables stay in free space
until they are reused. Every table block names itself and says how old it is,
which makes the old versions safe to recognise.
"""

import stat
import struct
from bisect import bisect_right

from .fsbase import (LOST, SAVED, BlockMap, DeletedFile, Filesystem, FsError, UsedRanges,
                     in_order)
from .unpack import unlzo, unzlib, unzstd

SUPER_AT = (0x10000, 0x4000000, 0x4000000000)
INODE_ITEM, INODE_REF, INODE_EXTREF, EXTENT_DATA = 1, 12, 13, 108
ROOT_ITEM, ROOT_BACKREF, EXTENT_ITEM, METADATA_ITEM, CHUNK_ITEM = 132, 144, 168, 169, 228
FS_TREE, FIRST_SUBVOLUME, LAST_SUBVOLUME, TOP_FOLDER = 5, 256, (1 << 64) - 257, 256
EXTENT_TREE = 2
LOG_TREE = (1 << 64) - 6           # changes written early, for programs that ask for it
SYSTEM_OR_METADATA = 2 | 4
RAID0, RAID10, RAID5, RAID6 = 8, 64, 128, 256
PIECE = 1 << 20

ITEM = struct.Struct("<QBQII")
POINTER = struct.Struct("<QBQQQ")


class Btrfs(Filesystem):
    def __init__(self, device, use_backup=False):
        super().__init__(device)
        best = None
        for at in SUPER_AT if use_backup else SUPER_AT[:1]:
            try:
                data = device.read(at, 4096)
            except EOFError:
                break
            if data[64:72] == b"_BHRfS_M" and struct.unpack_from("<Q", data, 48)[0] == at:
                age, = struct.unpack_from("<Q", data, 72)
                if best is None or age > best[0]:
                    best = age, data
        if not best:
            raise FsError("not a Btrfs filesystem")
        if device.read(SUPER_AT[0] + 64, 8) != b"_BHRfS_M":
            self.warnings.append("the first superblock is damaged; its spare copy was used")
        sb = self.sb = best[1]
        self.fs_type = "btrfs"
        self.root, self.chunk_root = struct.unpack_from("<QQ", sb, 80)
        total, self.used, _, self.devices = struct.unpack_from("<4Q", sb, 112)
        self.block_size, self.node_size = struct.unpack_from("<II", sb, 144)
        incompat, = struct.unpack_from("<Q", sb, 188)
        # With this feature the tables keep the original identity.
        self.identity = sb[571:587] if incompat & 0x400 else sb[32:48]
        self.label = sb[299:555].split(b"\0")[0].decode("utf-8", "replace")
        self.device_id, self.device_bytes = struct.unpack_from("<QQ", sb, 201)
        if self.block_size not in (4096, 8192, 16384, 32768, 65536) or not \
                self.block_size <= self.node_size <= 65536:
            raise FsError("the Btrfs superblock is damaged")
        self.end_block = min(self.device_bytes, device.size) // self.block_size
        self.chunks, self._starts, self._used, self._extents = [], [], None, {}

    @classmethod
    def probe(cls, device):
        fs = cls(device)
        return fs.fs_type, fs.label, fs.size

    def info(self):
        self._open()
        return [("Devices", str(self.devices)), ("In use", f"{self.used} bytes")]

    def _open(self):
        """Read the map from logical addresses to places on the disk."""
        if self.chunks:
            return
        size, = struct.unpack_from("<I", self.sb, 160)
        at, end = 811, 811 + min(size, 2048)
        while at + 17 + 48 <= end:
            _, kind, start = struct.unpack_from("<QBQ", self.sb, at)
            if kind != CHUNK_ITEM:
                break
            stripes = self._add_chunk(start, self.sb[at + 17:end])
            at += 17 + 48 + 32 * stripes
        self._starts = [c[0] for c in self.chunks]
        found = [(key[2], data) for key, data in self.items(self.chunk_root)
                 if key[1] == CHUNK_ITEM]
        if not found:
            raise FsError("the Btrfs chunk tree cannot be read")
        self.chunks = []
        for start, data in found:
            self._add_chunk(start, data)
        self.chunks.sort()
        self._starts = [c[0] for c in self.chunks]
        if self.devices > 1:
            self.warnings.append(f"this Btrfs is spread over {self.devices} disks; only what is "
                                 "whole on this one can be read")

    def _add_chunk(self, start, data):
        length, _, _, kind, _, _, _, stripes, _ = struct.unpack_from("<QQQQIIIHH", data)
        places = []
        for i in range(stripes):
            if 48 + 32 * i + 16 > len(data):
                break
            device, offset = struct.unpack_from("<QQ", data, 48 + 32 * i)
            if device == self.device_id:
                places.append(offset)
        if kind & (RAID0 | RAID10 | RAID5 | RAID6) and stripes > 1:
            places = []
        self.chunks.append((start, length, kind, places))
        return stripes

    def places(self, logical):
        """(places on this disk, bytes that follow in the same chunk)."""
        i = bisect_right(self._starts, logical) - 1
        if i >= 0:
            start, length, _, places = self.chunks[i]
            if logical < start + length:
                return [p + logical - start for p in places], start + length - logical
        return [], 0

    def read_logical(self, logical, size):
        out = []
        while size > 0:
            places, left = self.places(logical)
            if not places:
                raise EOFError("this data is not on this disk")
            n = min(size, left)
            out.append(self.dev.read(places[0], n))
            logical += n
            size -= n
        return b"".join(out)

    # -- trees -------------------------------------------------------------

    def _is_node(self, data, logical):
        return data[32:48] == self.identity and struct.unpack_from("<Q", data, 48)[0] == logical

    def leaf_items(self, data):
        """Yield ((object, type, offset), item) of a leaf."""
        count, = struct.unpack_from("<I", data, 96)
        for i in range(min(count, (len(data) - 101) // 25)):
            obj, kind, offset, at, size = ITEM.unpack_from(data, 101 + 25 * i)
            if 101 + at + size <= len(data):
                yield (obj, kind, offset), data[101 + at:101 + at + size]

    def leaves(self, root):
        """Yield the leaves of a tree that is in use."""
        queue, seen = [root], set()
        while queue:
            logical = queue.pop()
            if logical in seen:
                continue
            seen.add(logical)
            try:
                data = self.read_logical(logical, self.node_size)
            except EOFError:
                data = b""
            if not data or not self._is_node(data, logical):
                self.warnings.append("part of the Btrfs tables is damaged")
                continue
            if data[100] == 0:
                yield data
                continue
            count, = struct.unpack_from("<I", data, 96)
            count = min(count, (len(data) - 101) // 33)
            queue.extend(POINTER.unpack_from(data, 101 + 33 * i)[3]
                         for i in reversed(range(count)))

    def items(self, root):
        for leaf in self.leaves(root):
            yield from self.leaf_items(leaf)

    # -- space in use ------------------------------------------------------

    def _load_space(self):
        self._open()
        bs, used = self.block_size, []

        def use(logical, size):
            while size > 0:
                places, left = self.places(logical)
                if not left:
                    return
                n = min(size, left)
                used.extend((p // bs, -(-(p + n) // bs)) for p in places)
                logical += n
                size -= n

        extents = 0
        for (obj, kind, offset), data in self.items(self._tree(EXTENT_TREE)):
            if kind == EXTENT_ITEM:
                use(obj, offset)
                if len(data) >= 16:
                    self._extents[obj] = offset, struct.unpack_from("<Q", data, 8)[0]
            elif kind == METADATA_ITEM:
                use(obj, self.node_size)
            else:
                continue
            extents += 1
        if not extents:
            raise FsError("the Btrfs list of used space cannot be read")
        used.append((0, (1 << 20) // bs))
        used.extend((at // bs, (at + 65536) // bs) for at in SUPER_AT)
        self._used = UsedRanges(used)

    def group_bits(self, group):
        if self._used is None:
            self._load_space()
        first = group * self.group_size
        return self._used.bits(first, min(self.group_size, self.end_block - first))

    def _tree(self, number):
        for (obj, kind, _), data in self.items(self.root):
            if obj == number and kind == ROOT_ITEM:
                return struct.unpack_from("<Q", data, 176)[0]
        raise FsError("the Btrfs tree of trees cannot be read")

    # -- deleted files -----------------------------------------------------

    def _old_leaves(self, progress):
        """Yield (age, tree, leaf) of file tables that are not in use any more."""
        size, bs = self.node_size, self.block_size
        total = sum(c[1] for c in self.chunks if c[2] & SYSTEM_OR_METADATA)
        done = 0
        for start, length, kind, places in self.chunks:
            if not kind & SYSTEM_OR_METADATA or not places:
                continue
            for pos in range(0, length, PIECE):
                if progress:
                    progress("journal", done // bs, total // bs)
                n = min(PIECE, length - pos)
                done += n
                # The copies on one disk are the same, unless one is damaged.
                block = (places[0] + pos) // bs
                if self.allocated_in(block, n // bs) == n // bs:
                    continue
                data = self.dev.read(places[0] + pos, n)
                for at in range(0, n - size + 1, bs):
                    if data[at + 32:at + 48] != self.identity or data[at + 100]:
                        continue
                    logical, = struct.unpack_from("<Q", data, at + 48)
                    if logical != start + pos + at or self.allocated_in(block + at // bs, 1):
                        continue
                    age, tree = struct.unpack_from("<QQ", data, at + 80)
                    if tree in (FS_TREE, 1, LOG_TREE) or FIRST_SUBVOLUME <= tree <= LAST_SUBVOLUME:
                        yield age, tree, data[at:at + size]

    def scan(self, progress=None):
        self._open()
        if self._used is None:
            self._load_space()
        roots, subvolumes = {}, {}      # subvolumes: number -> (parent tree, folder, name)

        def subvolume(key, data):
            if key[1] == ROOT_BACKREF and len(data) >= 18:
                folder, _, n = struct.unpack_from("<QQH", data)
                subvolumes.setdefault(key[0], (key[2], folder, data[18:18 + n]))

        for key, data in self.items(self.root):
            if key[1] == ROOT_ITEM and (key[0] == FS_TREE
                                        or FIRST_SUBVOLUME <= key[0] <= LAST_SUBVOLUME):
                roots[key[0]] = struct.unpack_from("<Q", data, 176)[0]
            subvolume(key, data)

        live, names = set(), {}
        for n, (tree, root) in enumerate(roots.items()):
            if progress:
                progress("inodes", n, len(roots))
            for leaf in self.leaves(root):
                for key, data in self.leaf_items(leaf):
                    if key[1] == INODE_ITEM:
                        live.add((tree, key[0]))
                        if stat.S_ISDIR(struct.unpack_from("<I", data, 52)[0]):
                            names.setdefault((tree, key[0]), None)
                    elif key[1] == INODE_REF and names.get((tree, key[0]), 0) is None:
                        names[tree, key[0]] = self._name(key, data)

        inodes, extents, old_names, logs = {}, {}, {}, []

        def leaves():
            for age, tree, leaf in self._old_leaves(progress):
                if tree == LOG_TREE:
                    logs.append((age, leaf))
                else:
                    yield age, tree, leaf
            # A log does not say which subvolume it is for. Where there are
            # several, use it for the one that had a file with this number.
            for age, leaf in logs:
                for tree in roots if len(roots) > 1 else [FS_TREE]:
                    yield age, tree, leaf

        for age, tree, leaf in leaves():
            logged = struct.unpack_from("<Q", leaf, 88)[0] == LOG_TREE
            for key, data in self.leaf_items(leaf):
                if tree == 1:
                    subvolume(key, data)
                    continue
                who = tree, key[0]
                if who in live or key[0] < TOP_FOLDER:
                    continue
                if logged and len(roots) > 1 and who not in inodes and who not in old_names:
                    continue
                if key[1] == INODE_ITEM and len(data) >= 160:
                    links, = struct.unpack_from("<I", data, 40)
                    # Several versions can have the same age: take the last change.
                    version = age, *struct.unpack_from("<qI", data, 136), not logged
                    if links and (who not in inodes or version > inodes[who][0]):
                        inodes[who] = version, data
                elif key[1] in (INODE_REF, INODE_EXTREF):
                    if age > old_names.get(who, (0,))[0]:
                        found = self._name(key, data)
                        if found:
                            old_names[who] = age, found
                elif key[1] == EXTENT_DATA and len(data) >= 21:
                    extents.setdefault(who, []).append((age, not logged, key[2], data))
        names.update((who, found) for who, (_, found) in old_names.items())

        items = []
        for who in inodes.keys() | extents.keys() | old_names.keys():
            if who[1] == TOP_FOLDER and who[0] != FS_TREE and who not in old_names:
                continue
            path, complete = self._path(who, names, subvolumes)
            items.append(self._item(who, inodes.get(who), extents.get(who, ()), path, complete))
        # Newest first: numbers only ever go up.
        self.rate(sorted(items, key=lambda i: -i.ino))
        return in_order(items)

    @staticmethod
    def _name(key, data):
        """(folder, name) from an INODE_REF or INODE_EXTREF item."""
        if key[1] == INODE_REF and len(data) >= 10:
            n, = struct.unpack_from("<H", data, 8)
            return key[2], data[10:10 + n]
        if key[1] == INODE_EXTREF and len(data) >= 18:
            folder, _, n = struct.unpack_from("<QQH", data)
            return folder, data[18:18 + n]
        return None

    def _path(self, who, names, subvolumes):
        parts, tree, number = [], *who
        for _ in range(300):
            if number == TOP_FOLDER:
                if tree == FS_TREE:
                    return b"/" + b"/".join(reversed(parts)), True
                if tree not in subvolumes:
                    break
                tree, number, name = subvolumes[tree]
                parts.append(name)
                continue
            found = names.get((tree, number))
            if not found:
                break
            number, name = found
            parts.append(name)
        return (b"/".join(reversed(parts)) if parts else None), False

    def _item(self, who, inode, extents, path, complete):
        item = DeletedFile(who[1], who[0], stat.S_IFREG, LOST, None, path, complete,
                           source="old tables")
        age = float("inf")
        if inode:
            (age, *_), data = inode
            item.size, = struct.unpack_from("<Q", data, 16)
            mode, = struct.unpack_from("<I", data, 52)
            item.type, item.mode = stat.S_IFMT(mode), mode & 0o7777
            item.modified_at, = struct.unpack_from("<q", data, 136)
        if item.type not in SAVED:
            return item
        if item.is_dir:
            item.data, item.size = b"", None
            return item
        # For each position, the newest version that is not newer than the file.
        newest = {}
        for when, committed, pos, data in extents:
            length = struct.unpack_from("<Q", data, 45)[0] if len(data) >= 53 else 0
            version = when, committed, length
            if when <= age and (pos not in newest or version > newest[pos][0]):
                newest[pos] = version, data
        pieces = sorted((version, pos, data) for pos, (version, data) in newest.items())
        item.map, item.decode = BlockMap(), read_pieces
        item.pieces, covered = [], []
        bs = self.block_size
        for _, pos, data in pieces:
            _, whole, packing, locked, _, kind = struct.unpack_from("<QQBBHB", data)
            if locked:
                item.unsupported, item.note = True, "encrypted"
                return item
            if packing > 3:
                item.unsupported, item.note = True, "packed in an unknown way"
                return item
            if kind == 0:
                item.pieces.append((pos, None, 0, 0, whole, packing, data[21:]))
                covered.append((pos, pos + whole))
                continue
            if len(data) < 53:
                item.map.damaged = True
                continue
            at, disk_size, offset, length = struct.unpack_from("<QQQQ", data, 21)
            covered.append((pos, pos + length))
            if not at or kind == 2:
                continue                # a gap, or reserved and never written
            created, = struct.unpack_from("<Q", data)
            if self._extents.get(at) != (disk_size, created):
                # Freed. Otherwise a snapshot or a copy still has the data.
                start, size = (at, disk_size) if packing else (at + offset, length)
                places, left = self.places(start)
                if not places or left < size or places[0] % bs:
                    item.map.damaged = True
                    continue
                item.map.runs.append((pos // bs, places[0] // bs, -(-size // bs), False))
                item.pieces.append((pos, start, size, offset if packing else 0, length, packing,
                                    (places[0] // bs, -(-size // bs))))
            elif packing:
                item.pieces.append((pos, at, disk_size, offset, length, packing, None))
            else:
                item.pieces.append((pos, at + offset, length, 0, length, 0, None))
        if not item.size and covered:
            # Seen only while it was being written, or without its details.
            item.size = max((end for _, end in covered), default=None)
            item.note = "its exact size is not known"
            if item.size is None:
                item.map = None
            else:
                item.map.damaged = True
            return item
        if item.size and not covered:
            item.map, item.note = None, "its data is not recorded any more"
        elif item.type == stat.S_IFLNK:
            item.data = b"".join(d for _, d in read_pieces(self, item))[:item.size]
        return item


def read_pieces(fs, item):
    """Yield (position, bytes) for each piece, oldest first."""
    for pos, start, size, offset, length, packing, extra in item.pieces:
        length = min(length, item.size - pos)
        if length <= 0:
            continue
        if start is None:
            packed = extra
        elif isinstance(extra, tuple) and fs.allocated_in(*extra):
            if not packing:
                # Skip only the blocks that another file uses now.
                first, count = extra
                for i in range(count):
                    if i * fs.block_size < length and not fs.allocated_in(first + i, 1):
                        yield (pos + i * fs.block_size,
                               fs.read_blocks(first + i, 1)[:length - i * fs.block_size])
            continue
        elif not packing:
            for i in range(0, length, PIECE):
                yield pos + i, fs.read_logical(start + i, min(PIECE, length - i))
            continue
        else:
            packed = fs.read_logical(start, size)
        if packing:
            try:
                whole = {1: unzlib, 2: unlzo, 3: unzstd}[packing](packed, offset + length,
                                                                 fs.block_size)
            except ValueError:
                continue
        else:
            whole = packed
        yield pos, whole[offset:offset + length]
