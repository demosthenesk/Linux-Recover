# SPDX-License-Identifier: GPL-2.0-or-later
"""Read-only reader for ext2, ext3 and ext4."""

import stat
import struct
from bisect import bisect_right
from collections import OrderedDict

from .fsbase import BlockMap, Filesystem, FsError
from .journal import Journal, JournalError

ROOT_INO = 2
JOURNAL_INO = 8

COMPAT = {0x1: "dir_prealloc", 0x4: "has_journal", 0x8: "ext_attr", 0x10: "resize_inode",
          0x20: "dir_index", 0x200: "sparse_super2", 0x400: "fast_commit",
          0x800: "stable_inodes", 0x1000: "orphan_file"}
INCOMPAT = {0x1: "compression", 0x2: "filetype", 0x4: "needs_recovery", 0x8: "journal_dev",
            0x10: "meta_bg", 0x40: "extent", 0x80: "64bit", 0x100: "mmp", 0x200: "flex_bg",
            0x400: "ea_inode", 0x1000: "dirdata", 0x2000: "metadata_csum_seed",
            0x4000: "large_dir", 0x8000: "inline_data", 0x10000: "encrypt", 0x20000: "casefold"}
RO_COMPAT = {0x1: "sparse_super", 0x2: "large_file", 0x8: "huge_file", 0x10: "uninit_bg",
             0x20: "dir_nlink", 0x40: "extra_isize", 0x100: "quota", 0x200: "bigalloc",
             0x400: "metadata_csum", 0x1000: "read-only", 0x2000: "project",
             0x8000: "verity", 0x10000: "orphan_present"}

FL_INDEX = 0x1000
FL_HUGE_FILE = 0x40000
FL_EXTENTS = 0x80000
FL_ENCRYPT = 0x800
FL_INLINE_DATA = 0x10000000

EXTENT_MAGIC = 0xF30A

# directory entry file type -> stat type
DIRENT_TYPES = {1: stat.S_IFREG, 2: stat.S_IFDIR, 3: stat.S_IFCHR, 4: stat.S_IFBLK,
                5: stat.S_IFIFO, 6: stat.S_IFSOCK, 7: stat.S_IFLNK}
VALID_TYPES = frozenset(DIRENT_TYPES.values())


class ExtError(FsError):
    pass


class Superblock:
    def __init__(self, raw):
        if len(raw) < 1024 or struct.unpack_from("<H", raw, 0x38)[0] != 0xEF53:
            raise ExtError("no ext2, ext3 or ext4 filesystem found")
        u16 = lambda o: struct.unpack_from("<H", raw, o)[0]
        u32 = lambda o: struct.unpack_from("<I", raw, o)[0]
        self.compat, self.incompat, self.ro_compat = u32(0x5C), u32(0x60), u32(0x64)
        self.inodes_count = u32(0x00)
        self.blocks_count = u32(0x04)
        self.first_data_block = u32(0x14)
        if u32(0x18) > 6:
            raise ExtError("the superblock is damaged (block size)")
        self.block_size = 1024 << u32(0x18)
        self.has_bigalloc = bool(self.ro_compat & 0x200)
        self.cluster_ratio = 1 << (u32(0x1C) - u32(0x18)) if self.has_bigalloc and \
            u32(0x18) <= u32(0x1C) <= 20 else 1
        self.blocks_per_group = u32(0x20)
        self.inodes_per_group = u32(0x28)
        self.rev = u32(0x4C)
        self.inode_size = u16(0x58) if self.rev else 128
        self.first_ino = u32(0x54) if self.rev else 11
        self.uuid = raw[0x68:0x78].hex()
        self.label = raw[0x78:0x88].split(b"\0")[0].decode("utf-8", "replace")
        self.journal_inum = u32(0xE0)
        self.last_orphan = u32(0xE8)
        self.first_meta_bg = u32(0x104)
        self.is_64bit = bool(self.incompat & 0x80)
        self.desc_size = 32
        if self.is_64bit:
            self.desc_size = max(u16(0xFE), 64)
            self.blocks_count |= u32(0x150) << 32
        self.has_group_csum = bool(self.ro_compat & 0x410)
        if (not self.blocks_per_group or not self.inodes_per_group or not self.inodes_count
                or self.blocks_count <= self.first_data_block
                or self.inode_size < 128 or self.inode_size > self.block_size
                or self.inode_size & (self.inode_size - 1)
                or self.desc_size > self.block_size):
            raise ExtError("the superblock is damaged")
        self.group_count = -(-(self.blocks_count - self.first_data_block) // self.blocks_per_group)

    @property
    def features(self):
        names = []
        for value, table in ((self.compat, COMPAT), (self.incompat, INCOMPAT),
                             (self.ro_compat, RO_COMPAT)):
            for bit in range(32):
                if value >> bit & 1:
                    names.append(table.get(1 << bit, f"unknown_{1 << bit:#x}"))
        return names

    @property
    def fs_type(self):
        if self.incompat & (0x40 | 0x80 | 0x200 | 0x8000) or self.ro_compat & 0x678:
            return "ext4"
        return "ext3" if self.compat & 0x4 else "ext2"


class Inode:
    __slots__ = ("ino", "mode", "uid", "gid", "size", "atime", "ctime", "mtime", "dtime",
                 "links", "blocks", "flags", "i_block", "generation", "file_acl", "raw")

    def __init__(self, ino, raw):
        (self.mode, uid, size, self.atime, self.ctime, self.mtime, self.dtime, gid, self.links,
         blocks, self.flags) = struct.unpack_from("<HH5IHHII", raw, 0)
        self.ino = ino
        self.i_block = raw[0x28:0x64]
        self.generation, acl, size_high = struct.unpack_from("<III", raw, 0x64)
        blocks_high, acl_high, uid_high, gid_high = struct.unpack_from("<4H", raw, 0x74)
        self.size = size | (size_high << 32 if stat.S_ISREG(self.mode) else 0)
        self.blocks = blocks | blocks_high << 32
        self.file_acl = acl | acl_high << 32
        self.uid, self.gid = uid | uid_high << 16, gid | gid_high << 16
        self.raw = raw

    @property
    def type(self):
        return stat.S_IFMT(self.mode)

    @property
    def is_dir(self):
        return stat.S_ISDIR(self.mode)

    @property
    def valid(self):
        return self.type in VALID_TYPES

    @property
    def has_map(self):
        """True if the inode still says where its data is."""
        if self.flags & FL_INLINE_DATA:
            return True
        if self.flags & FL_EXTENTS:
            magic, entries = struct.unpack_from("<HH", self.i_block)
            return magic == EXTENT_MAGIC and entries > 0
        return any(self.i_block)


class ExtFS(Filesystem):
    """`fs_type` is "ext2", "ext3" or "ext4" to override the detected type.

    The type decides where to look: ext3 and ext4 have a journal, and ext2 and
    ext3 leave old block lists in free space. How each file is stored is always
    read from the file itself.
    """

    def __init__(self, device, superblock=None, block_size=None, fs_type=None):
        super().__init__(device)
        self.overlay = {}
        self.journal = None
        self._cache = OrderedDict()
        self._open_superblock(superblock, block_size)
        self.block_size = self.sb.block_size
        self.first_block, self.end_block = self.sb.first_data_block, self.sb.blocks_count
        self.group_size = self.sb.blocks_per_group
        self.label = self.sb.label
        self.fs_type = fs_type or self.sb.fs_type
        self.forced = fs_type is not None and fs_type != self.sb.fs_type
        if self.forced:
            self.warnings.append(f"this looks like {self.sb.fs_type}, but is read as {fs_type} "
                                 "as you chose")
        # Files on ext4 use block lists only if it was upgraded from ext2 or ext3.
        self.has_block_lists = self.fs_type != "ext4" or not self.sb.incompat & 0x40
        if self.sb.incompat & 0x8:
            raise ExtError("this is an external journal, not a filesystem")
        unknown = self.sb.incompat & ~sum(INCOMPAT)
        if unknown:
            self.warnings.append(f"unknown filesystem features {unknown:#x}; results may be wrong")
        if self.sb.incompat & 0x1:
            self.warnings.append("compressed filesystems are not supported; results may be wrong")
        if self.sb.blocks_count * self.block_size > device.size:
            self.warnings.append("the filesystem is larger than the image or device; "
                                 "it may be cut short")
        self._read_groups()
        self._open_journal()

    # -- opening ---------------------------------------------------------

    def _open_superblock(self, block, block_size):
        if block is not None:
            sizes = [block_size] if block_size else [1024, 2048, 4096, 8192, 16384, 32768, 65536]
            places = [(block, size) for size in sizes]
        else:
            places = [(None, None), (8193, 1024), (16384, 2048), (32768, 4096)]
        error = None
        for number, size in places:
            pos = 1024 if not number else number * size
            try:
                sb = Superblock(self.dev.read(pos, 1024))
            except (ExtError, EOFError) as e:
                error = error or e
                continue
            if number and sb.block_size != size:
                continue
            self.sb = sb
            self.sb_block = number if number else sb.first_data_block
            if number and block is None:
                self.warnings.append(f"the main superblock is damaged; using the backup at "
                                     f"block {number}")
            return
        raise ExtError(str(error) if isinstance(error, ExtError)
                       else "no ext2, ext3 or ext4 filesystem found")

    def _has_super(self, group):
        if self.sb.compat & 0x200:
            return group == 0
        if group <= 1 or not self.sb.ro_compat & 0x1:
            return True
        for base in (3, 5, 7):
            n = base
            while n < group:
                n *= base
            if n == group:
                return True
        return False

    def _desc_block(self, index):
        sb = self.sb
        if not sb.incompat & 0x10 or index < sb.first_meta_bg:
            return self.sb_block + 1 + index
        group = index * (self.block_size // sb.desc_size)
        first = sb.first_data_block + group * sb.blocks_per_group
        return first + (1 if self._has_super(group) else 0)

    def _read_groups(self):
        sb = self.sb
        per_block = self.block_size // sb.desc_size
        self.groups = []
        for index in range(-(-sb.group_count // per_block)):
            data = self.read_block(self._desc_block(index))
            for pos in range(0, per_block * sb.desc_size, sb.desc_size):
                if len(self.groups) == sb.group_count:
                    break
                bb, ib, it = struct.unpack_from("<III", data, pos)
                flags = struct.unpack_from("<H", data, pos + 0x12)[0]
                unused = struct.unpack_from("<H", data, pos + 0x1C)[0]
                if sb.desc_size >= 64:
                    hi = struct.unpack_from("<III", data, pos + 0x20)
                    bb, ib, it = bb | hi[0] << 32, ib | hi[1] << 32, it | hi[2] << 32
                    unused |= struct.unpack_from("<H", data, pos + 0x32)[0] << 16
                if not sb.has_group_csum:
                    flags = unused = 0
                self.groups.append((bb, ib, it, flags, min(unused, sb.inodes_per_group)))
        self._tables = sorted((g[2], n) for n, g in enumerate(self.groups))
        self._table_starts = [t[0] for t in self._tables]
        self._table_len = -(-sb.inodes_per_group * sb.inode_size // self.block_size)

    def _open_journal(self):
        sb = self.sb
        if self.fs_type == "ext2" or not (sb.compat & 0x4 or self.forced):
            return
        if sb.compat & 0x4 and not sb.journal_inum:
            self.warnings.append("the journal is on another device and was not read")
            return
        try:
            inode = self.inode(sb.journal_inum or JOURNAL_INO)
            bmap = self.block_map(inode)
            blocks = [p + i for _, p, c, _ in bmap.runs for i in range(c)]
            if not blocks:
                raise JournalError("the journal inode is empty")
            read = lambda n: self.dev.read(blocks[n] * self.block_size, self.block_size)
            self.journal = Journal(read, len(blocks), self.block_size)
            pending = self.journal.pending() if sb.incompat & 0x4 else {}
        except (JournalError, ExtError, EOFError, IndexError) as e:
            self.warnings.append(f"the journal could not be read: {e}")
            return
        if pending:
            self.overlay = pending
            self._cache.clear()
            self._bits.clear()
            self.warnings.append("the filesystem was not cleanly unmounted; pending journal "
                                 "changes were applied in memory only")
            self._read_groups()
        if self.journal.fast_commit and sb.incompat & 0x4:
            self.warnings.append("fast commit records are not read; the newest changes may be "
                                 "missing")

    # -- blocks ----------------------------------------------------------

    def read_block(self, block):
        data = self.overlay.get(block)
        if data is not None:
            return data
        data = self._cache.get(block)
        if data is None:
            if not 0 <= block < self.sb.blocks_count:
                raise ExtError(f"block {block} is outside the filesystem")
            data = self.dev.read(block * self.block_size, self.block_size)
            self._cache[block] = data
            if len(self._cache) > 512:
                self._cache.popitem(last=False)
        else:
            self._cache.move_to_end(block)
        return data

    @classmethod
    def probe(cls, device):
        sb = Superblock(device.read(1024, 1024))
        return sb.fs_type, sb.label, sb.blocks_count * sb.block_size

    def group_bits(self, group):
        bb, _, _, flags, _ = self.groups[group]
        if flags & 0x2:
            return 0
        bits, ratio = int.from_bytes(self.read_block(bb), "little"), self.sb.cluster_ratio
        if ratio == 1:
            return bits
        # With bigalloc one bit stands for a cluster of several blocks.
        text = format(bits & (1 << self.group_size // ratio) - 1, "b")
        return int("".join(bit * ratio for bit in text), 2)

    def info(self):
        sb = self.sb
        lines = [("Inodes", f"{sb.inodes_count} of {sb.inode_size} bytes"),
                 ("Features", " ".join(sb.features) or "-")]
        if self.journal:
            done = self.journal.transactions
            span = f", transactions {min(done)} to {max(done)}" if done else ""
            lines.append(("Journal", f"{self.journal.end} blocks, old copies of "
                                     f"{len(self.journal.copies)} blocks{span}"))
        else:
            lines.append(("Journal", "none"))
        return lines

    def scan(self, progress=None):
        from .deleted import DeletedScanner
        return DeletedScanner(self, progress).scan()

    # -- inodes ----------------------------------------------------------

    def inode(self, ino):
        if not 1 <= ino <= self.sb.inodes_count:
            raise ExtError(f"inode {ino} is outside the filesystem")
        group, index = divmod(ino - 1, self.sb.inodes_per_group)
        block, pos = divmod(index * self.sb.inode_size, self.block_size)
        data = self.read_block(self.groups[group][2] + block)
        return Inode(ino, data[pos:pos + self.sb.inode_size])

    def table_first_inode(self, block):
        """First inode number in an inode table block, or None for other blocks."""
        i = bisect_right(self._table_starts, block) - 1
        if i < 0 or block - self._table_starts[i] >= self._table_len:
            return None
        per_block = self.block_size // self.sb.inode_size
        return self._tables[i][1] * self.sb.inodes_per_group + \
            (block - self._table_starts[i]) * per_block + 1

    def inodes_in_block(self, block, data):
        first = self.table_first_inode(block)
        size = self.sb.inode_size
        for i in range(self.block_size // size):
            yield first + i, data[i * size:(i + 1) * size]

    def deleted_inode_numbers(self, progress=None):
        """Inodes that were used and are now unlinked, from the inode tables."""
        sb = self.sb
        # mode at 0x00, dtime at 0x14, links at 0x1A
        fields = struct.Struct(f"<H18xI2xH{sb.inode_size - 28}x")
        per_block = self.block_size // sb.inode_size
        for group, (_, _, table, flags, unused) in enumerate(self.groups):
            if progress:
                progress(group, sb.group_count)
            if flags & 0x1:
                continue
            count = sb.inodes_per_group - unused
            base = group * sb.inodes_per_group + 1
            for n in range(-(-count // per_block)):
                try:
                    data = self.read_block(table + n)
                except (ExtError, EOFError):
                    self.warnings.append(f"the inode table of group {group} could not be read")
                    break
                for i, (mode, dtime, links) in enumerate(fields.iter_unpack(data)):
                    ino = base + n * per_block + i
                    if mode and dtime and not links and ino >= sb.first_ino:
                        yield ino

    # -- file data maps --------------------------------------------------

    def block_map(self, inode, read=None):
        """Map an inode's data. `read(block, check)` supplies its map blocks:
        it returns the first version of the block that `check` accepts, or None."""
        if read is None:
            def read(block, check):
                data = self.read_block(block)
                return data if check(data) else None
        bmap = BlockMap()
        if inode.flags & FL_INLINE_DATA:
            return bmap
        if inode.type == stat.S_IFLNK and inode.size < 60 and not inode.flags & FL_EXTENTS:
            return bmap
        if inode.type not in (stat.S_IFREG, stat.S_IFDIR, stat.S_IFLNK):
            return bmap
        if inode.flags & FL_EXTENTS:
            self._map_extents(inode.i_block, bmap, read, None)
        else:
            self._map_indirect(inode, bmap, read)
        if not self.sb.has_bigalloc:
            unit = 1 if inode.flags & FL_HUGE_FILE else self.block_size // 512
            expected = inode.blocks // unit - (1 if inode.file_acl else 0)
            if bmap.data_blocks + len(bmap.meta_blocks) < expected:
                bmap.damaged = True
        return bmap

    def _map_extents(self, node, bmap, read, depth):
        magic, entries, limit, found_depth = struct.unpack_from("<4H", node)
        if magic != EXTENT_MAGIC or entries > limit or 12 + entries * 12 > len(node) \
                or found_depth > 5 or (depth is not None and depth != found_depth):
            bmap.damaged = True
            return
        for pos in range(12, 12 + entries * 12, 12):
            if found_depth == 0:
                logical, count, high, low = struct.unpack_from("<IHHI", node, pos)
                unwritten = count > 32768
                count -= 32768 if unwritten else 0
                physical = low | high << 32
                if self.valid_run(physical, count):
                    bmap.add(logical, physical, count, unwritten)
                else:
                    bmap.damaged = True
                continue
            logical, low, high = struct.unpack_from("<IIH", node, pos)
            child = low | high << 32
            want = found_depth - 1

            def check(data):
                m, n, top, d = struct.unpack_from("<4H", data)
                return m == EXTENT_MAGIC and 0 < n <= top and d == want and \
                    struct.unpack_from("<I", data, 12)[0] == logical

            data = read(child, check) if self.valid_run(child, 1) else None
            if data is None or len(bmap.meta_blocks) > self.sb.blocks_count:
                bmap.damaged = True
                continue
            bmap.meta_blocks.append(child)
            self._map_extents(data, bmap, read, want)

    def _map_indirect(self, inode, bmap, read):
        slots = struct.unpack("<15I", inode.i_block)
        per_block = self.block_size // 4
        limit = self.sb.blocks_count
        fmt = f"<{per_block}I"

        def check(data):
            return any(data) and max(struct.unpack(fmt, data)) < limit

        def walk(block, level, logical):
            if not block:
                return
            if not self.valid_run(block, 1):
                bmap.damaged = True
                return
            if level == 0:
                bmap.add(logical, block, 1)
                return
            data = read(block, check)
            if data is None:
                bmap.damaged = True
                return
            bmap.meta_blocks.append(block)
            step = per_block ** (level - 1)
            for i, child in enumerate(struct.unpack(fmt, data)):
                if child:
                    walk(child, level - 1, logical + i * step)

        for i in range(12):
            walk(slots[i], 0, i)
        logical = 12
        for level in (1, 2, 3):
            walk(slots[11 + level], level, logical)
            logical += per_block ** level

    # -- directories -----------------------------------------------------

    def _rec_len(self, value):
        if self.block_size < 65536:
            return value
        return self.block_size if value in (0, 65535) else (value & 65532) | (value & 3) << 16

    def dir_entries(self, data):
        """Entries of one directory block as (live, inode, type, name).

        `live` is False for a name found in the unused space inside another
        entry, where older kernels leave deleted names. Returns None if this
        is not a directory block.
        """
        size, pos, found = len(data), 0, []
        has_type = self.sb.incompat & 0x2
        while pos < size:
            if pos + 8 > size:
                return None
            ino, rec_len, name_len, ftype = struct.unpack_from("<IHBB", data, pos)
            rec_len = self._rec_len(rec_len)
            if rec_len < 8 or rec_len % 4 or pos + rec_len > size or 8 + name_len > rec_len:
                return None
            if ino > self.sb.inodes_count:
                return None
            name = data[pos + 8:pos + 8 + name_len]
            if ino:
                if not name_len or b"\0" in name or b"/" in name:
                    return None
                found.append((True, ino, ftype if has_type else 0, name))
            used = 8 + (name_len + 3 & ~3) if ino else 0
            if not self._is_index(data, pos, ino, rec_len, name):
                self._slack(data, pos + used, pos + rec_len, has_type, found)
            pos += rec_len
        return found

    def _is_index(self, data, pos, ino, rec_len, name):
        """Hashed directories keep their index where it looks like free space."""
        if pos == 12 and name == b".." and rec_len >= self.block_size - 12 - 12:
            return data[28:32] == b"\0\0\0\0" and data[33:34] == b"\x08"
        if pos == 0 and not ino and rec_len == self.block_size:
            limit, count = struct.unpack_from("<HH", data, 8)
            full = (self.block_size - 8) // 8
            return limit in (full, full - 1) and 0 < count <= limit
        return False

    def _slack(self, data, pos, end, has_type, found):
        while pos + 12 <= end:
            ino, rec_len, name_len, ftype = struct.unpack_from("<IHBB", data, pos)
            name = data[pos + 8:pos + 8 + name_len]
            if (0 < ino <= self.sb.inodes_count and name_len and pos + 8 + name_len <= end
                    and rec_len % 4 == 0 and rec_len >= 8 + name_len
                    and (1 <= ftype <= 7 if has_type else ftype == 0)
                    and b"\0" not in name and b"/" not in name):
                found.append((False, ino, ftype if has_type else 0, name))
                pos += 8 + (name_len + 3 & ~3)
            else:
                pos += 4

    def inline_dir_entries(self, inode):
        """Entries of a small directory stored inside its inode."""
        parent = struct.unpack_from("<I", inode.i_block)[0]
        found = [(True, parent, 2, b"..")]
        has_type = self.sb.incompat & 0x2
        for area in (inode.i_block[4:], self.inline_xattr(inode)):
            pos = 0
            while pos + 8 <= len(area):
                ino, rec_len, name_len, ftype = struct.unpack_from("<IHBB", area, pos)
                if rec_len < 8 or pos + rec_len > len(area) or 8 + name_len > rec_len:
                    break
                name = area[pos + 8:pos + 8 + name_len]
                if 0 < ino <= self.sb.inodes_count and name_len and b"/" not in name:
                    found.append((True, ino, ftype if has_type else 0, name))
                pos += rec_len
        return found

    def inline_xattr(self, inode):
        """The part of inline data kept in the inode's `system.data` attribute."""
        raw = inode.raw
        if len(raw) <= 132:
            return b""
        start = 128 + struct.unpack_from("<H", raw, 0x80)[0]
        if start + 4 > len(raw) or raw[start:start + 4] != b"\x00\x00\x02\xea":
            return b""
        first = pos = start + 4
        while pos + 16 <= len(raw) and raw[pos:pos + 4] != b"\0\0\0\0":
            name_len, index, offset, _, size = struct.unpack_from("<BBHII", raw, pos)
            if index == 7 and raw[pos + 16:pos + 16 + name_len] == b"data":
                return raw[first + offset:first + offset + size]
            pos += 16 + (name_len + 3 & ~3)
        return b""
