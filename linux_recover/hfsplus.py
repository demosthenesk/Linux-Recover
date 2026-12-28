# SPDX-License-Identifier: GPL-2.0-or-later
"""Read HFS+ and find deleted files on it.

All names, sizes and places are records in one table, the catalog. Removing a
record moves the ones after it, which leaves old bytes in the unused end of a
table block. Freed table blocks and the journal of macOS keep more of them.
A record says whose it is, so whatever is found can be checked.
"""

import re
import stat
import struct
import unicodedata

from .fsbase import LOST, BlockMap, DeletedFile, Filesystem, FsError, in_order

ROOT_PARENT, ROOT, FIRST_USER = 1, 2, 16
FOLDER, FILE = 1, 2
FOLDER_SIZE, FILE_SIZE = 88, 248
SINCE_1904 = 2_082_844_800
PACKED = 0x20                   # set by macOS on files it stores compressed
JOURNALED = 1 << 13
# The start of a catalog record: its type, flags, and for files a zero field.
RECORD = re.compile(rb"(?s)\x00\x02\x00.\x00\x00\x00\x00|\x00\x01\x00.")
OVERFLOW = re.compile(rb"(?s)\x00\x0a\x00\x00....")
GREEK_TONOS = re.compile("([\u0370-\u03ff]\u0308?)\u030d")
PIECE = 1 << 20
LONGEST = 8 + 2 * 255 + FILE_SIZE


class Entry:
    """A file or folder record of the catalog."""

    def __init__(self, data, key, at):
        n, = struct.unpack_from(">H", data, key + 6)
        self.parent, = struct.unpack_from(">I", data, key + 2)
        self.text = data[key + 8:key + 8 + 2 * n].decode("utf-16-be", "replace")
        self.kind, self.flags, _, self.number, _, self.modified, self.changed = \
            struct.unpack_from(">HHIIIII", data, at)
        self.owner_flags, self.mode = struct.unpack_from(">BH", data, at + 41)
        self.fork = data[at + 88:at + 168] if self.kind == FILE else b""
        self.size = struct.unpack_from(">Q", self.fork)[0] if self.fork else None

    @property
    def name(self):
        # HFS+ splits accented letters in two; everyone else joins them. Its
        # old rules use another mark for the Greek tonos. It also keeps ":"
        # for what is shown as "/".
        text = GREEK_TONOS.sub("\\1\u0301", self.text)
        text = unicodedata.normalize("NFC", text).replace("/", ":").replace("\0", "\u2400")
        return text.encode("utf-8", "replace")

    @property
    def runs(self):
        return [r for r in struct.iter_unpack(">II", self.fork[16:]) if r[1]]


class HfsPlus(Filesystem):
    def __init__(self, device, use_backup=False):
        super().__init__(device)
        head = device.read(1024, 512)
        if head[:2] not in (b"H+", b"HX") and use_backup:
            head = device.read(device.size // 512 * 512 - 1024, 512)
            self.warnings.append("the first sectors are damaged; their spare copy was used")
        version, self.attributes = struct.unpack_from(">HI", head, 2)
        if head[:2] not in (b"H+", b"HX") or version not in (4, 5):
            raise FsError("not an HFS+ filesystem")
        self.fs_type = "hfsplus"
        self.journal_info, = struct.unpack_from(">I", head, 12)
        self.files, self.folders, self.block_size, self.end_block = struct.unpack_from(
            ">4I", head, 32)
        if self.block_size < 512 or self.block_size & self.block_size - 1 or not self.end_block:
            raise FsError("the HFS+ header is damaged")
        self._pieces = {}           # file -> {first block in the file: runs}
        self._overflow(self._read_all(self._special(head[192:272])))
        self.space = self._special(head[112:192], 6)
        self.catalog = self._special(head[272:352], 4)
        first = self._read_runs(self.catalog, 0, 512)
        self.node_size, = struct.unpack_from(">H", first, 32)
        if self.node_size not in (512, 1024, 2048, 4096, 8192, 16384, 32768):
            raise FsError("the HFS+ catalog is damaged")
        self.first_leaf, = struct.unpack_from(">I", first, 24)
        for entry in self._leaf_entries(self._node(self.first_leaf)):
            if entry.parent == ROOT_PARENT:
                self.label = entry.name.decode()

    @classmethod
    def probe(cls, device):
        fs = cls(device)
        return fs.fs_type, fs.label, fs.size

    def info(self):
        return [("Contents", f"{self.files} files, {self.folders} folders"),
                ("Journal", "yes" if self.attributes & JOURNALED else "none")]

    # -- special files -----------------------------------------------------

    def _special(self, fork, number=0):
        """The pieces of a table, as (block, count)."""
        need, = struct.unpack_from(">I", fork, 12)
        runs = [r for r in struct.iter_unpack(">II", fork[16:]) if r[1]]
        have = sum(n for _, n in runs)
        while number and have < need:
            more = self._pieces.get(number, {}).get(have)
            if not more:
                self.warnings.append("part of an HFS+ table could not be found")
                break
            runs += more
            have = sum(n for _, n in runs)
        return runs

    def _read_runs(self, runs, pos, length):
        out, start, bs = [], 0, self.block_size
        for block, count in runs:
            end = start + count * bs
            if start <= pos < end and length > 0:
                n = min(length, end - pos)
                out.append(self.dev.read(block * bs + pos - start, n))
                pos += n
                length -= n
            start = end
        if length > 0:
            raise EOFError("an HFS+ table ends too early")
        return b"".join(out)

    def group_bits(self, group):
        # Here the first block is the highest bit of a byte.
        size = self.group_size // 8
        count = min(self.group_size, self.end_block - group * self.group_size)
        n = -(-count // 8)
        data = self._read_runs(self.space, group * size, n)
        bits = int.from_bytes(data.translate(MIRROR), "little")
        return bits & (1 << count) - 1

    # -- the catalog -------------------------------------------------------

    def _node(self, number):
        return self._read_runs(self.catalog, number * self.node_size, self.node_size)

    def _offsets(self, node):
        count, = struct.unpack_from(">H", node, 10)
        count = min(count, (self.node_size - 14) // 2 - 1)
        return struct.unpack(f">{count + 1}H", node[self.node_size - 2 * count - 2:])[::-1]

    def _leaf_entries(self, node):
        for at in self._offsets(node)[:-1]:
            if at + 8 > len(node):
                continue
            size, = struct.unpack_from(">H", node, at)
            start = at + 2 + size
            if start + 2 <= len(node) and node[start:start + 2] in (b"\0\1", b"\0\2") and \
                    start + (FILE_SIZE if node[start + 1] == FILE else FOLDER_SIZE) <= len(node):
                yield Entry(node, at, start)

    def _find_entries(self, data):
        """Find records anywhere in these bytes."""
        at = 0
        while match := RECORD.search(data, at):
            at = match.start()
            size = FILE_SIZE if data[at + 1] == FILE else FOLDER_SIZE
            if at + size <= len(data):
                key = self._key_before(data, at)
                if key is not None:
                    entry = Entry(data, key, at)
                    if entry.number >= FIRST_USER and entry.parent >= ROOT and self._sound(entry):
                        yield entry
            at += 1

    @staticmethod
    def _key_before(data, at):
        for n in range(1, min(255, (at - 8) // 2) + 1):
            key = at - 8 - 2 * n
            if data[key + 7] == n and data[key + 6] == 0 and \
                    int.from_bytes(data[key:key + 2], "big") == 6 + 2 * n:
                return key
        return None

    def _sound(self, entry):
        if not entry.modified or entry.kind == FOLDER:
            return bool(entry.modified) and not entry.flags & ~0xFF
        blocks, = struct.unpack_from(">I", entry.fork, 12)
        runs = entry.runs
        return all(self.valid_run(b, n) for b, n in runs) and \
            sum(n for _, n in runs) <= blocks <= self.end_block and \
            entry.size <= blocks * self.block_size

    # -- deleted files -----------------------------------------------------

    def _table_size(self, runs):
        return sum(n for _, n in runs) * self.block_size

    def _journal(self):
        """(position, size) of the journal on this disk, or None."""
        if not self.attributes & JOURNALED or not self.valid_run(self.journal_info, 1):
            return None
        flags, = struct.unpack_from(">I", self.read_blocks(self.journal_info, 1))
        start, size = struct.unpack_from(">QQ", self.read_blocks(self.journal_info, 1), 36)
        if not flags & 1 or start + size > self.end_block * self.block_size:
            return None
        return start, size

    def scan(self, progress=None):
        live, number, seen = {}, self.first_leaf, set()
        total = self._table_size(self.catalog) // self.node_size
        while number and number not in seen:
            seen.add(number)
            if progress:
                progress("folders", len(seen), total)
            try:
                node = self._node(number)
            except EOFError:
                self.warnings.append("part of the HFS+ catalog is damaged")
                break
            for entry in self._leaf_entries(node):
                live[entry.number] = entry
            number, = struct.unpack_from(">I", node)

        found = {}

        def keep(entry):
            if entry.number in live:
                return
            old = found.get(entry.number)
            if old is None or (entry.changed, entry.modified, entry.size or 0) >= (
                    old.changed, old.modified, old.size or 0):
                found[entry.number] = entry

        # Blocks of the table are searched whole: records also remain in ones in use.
        for number in range(1, total):
            if progress:
                progress("inodes", number, total)
            try:
                node = self._node(number)
            except EOFError:
                break
            for entry in self._find_entries(node):
                keep(entry)
        journal = self._journal()
        if journal:
            start, size = journal
            for at in range(0, size, PIECE):
                if progress:
                    progress("journal", at // self.block_size, size // self.block_size)
                data = self.dev.read(start + at, min(PIECE + LONGEST, size - at))
                for entry in self._find_entries(data):
                    keep(entry)
                self._overflow(data)
        known = {**found, **live}
        items = [self._item(e, known) for e in found.values()]
        self.rate(sorted(items, key=lambda i: -i.ino))
        return in_order(items)

    def _read_all(self, runs):
        out = []
        for block, count in runs:
            if self.valid_run(block, count):
                out.append(self.read_blocks(block, count))
        return b"".join(out)

    def _overflow(self, data):
        """Collect the further pieces of files that have more than eight."""
        for match in OVERFLOW.finditer(data):
            at = match.start()
            if at + 76 > len(data):
                break
            number, start = struct.unpack_from(">II", data, at + 4)
            runs = [r for r in struct.iter_unpack(">II", data[at + 12:at + 76]) if r[1]]
            if start and runs and all(
                    self.valid_run(b, n) for b, n in runs):
                self._pieces.setdefault(number, {}).setdefault(start, runs)

    def _path(self, entry, known):
        parts, seen = [entry.name], {entry.number}
        parent = entry.parent
        while parent != ROOT:
            above = known.get(parent)
            if parent in seen or not above or above.kind != FOLDER:
                return b"/".join(reversed(parts)), False
            seen.add(parent)
            parts.append(above.name)
            parent = above.parent
        return b"/" + b"/".join(reversed(parts)), True

    def _item(self, entry, known):
        path, complete = self._path(entry, known)
        kind = stat.S_IFMT(entry.mode)
        if entry.kind == FOLDER:
            kind = stat.S_IFDIR
        elif kind != stat.S_IFLNK:
            kind = stat.S_IFREG
        item = DeletedFile(entry.number, 0, kind, LOST, entry.size, path, complete, None,
                           entry.modified - SINCE_1904, "catalog", "", entry.mode & 0o7777)
        if entry.kind == FOLDER:
            item.data = b""
            return item
        if entry.owner_flags & PACKED:
            item.unsupported, item.note = True, "packed by macOS, which cannot be read"
            return item
        if not entry.size:
            item.data = b""
            return item
        need, have = -(-entry.size // self.block_size), 0
        item.map = bmap = BlockMap()
        runs = entry.runs
        while runs and have < need:
            for block, count in runs:
                count = min(count, need - have)
                if count:
                    bmap.add(have, block, count)
                have += count
            runs = self._pieces.get(entry.number, {}).get(have)
        bmap.damaged = have < need
        if kind == stat.S_IFLNK and not bmap.damaged and entry.size < 4096 and \
                not any(self.allocated_in(b, c) for _, b, c, _ in bmap.runs):
            item.data = b"".join(self.read_blocks(b, c) for _, b, c, _ in bmap.runs)[:entry.size]
        return item


MIRROR = bytes(int(f"{i:08b}"[::-1], 2) for i in range(256))
