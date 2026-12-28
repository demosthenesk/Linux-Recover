# SPDX-License-Identifier: GPL-2.0-or-later
"""Read FAT12, FAT16 and FAT32, and find deleted files on them.

Deleting a file only overwrites the first byte of its folder entry and frees
its clusters. The name, the size and the first cluster stay. The list of the
other clusters is wiped, so a file is taken to be in one piece, which is what
these systems try to achieve. What contradicts that is rated partial.
"""

import re
import stat
import struct
import time
from array import array

from .carve import follows_format
from .filetypes import SIGNATURES
from .fsbase import GOOD, LOST, PARTIAL, BlockMap, DeletedFile, Filesystem, FsError, in_order

DELETED = 0xE5
LONG_NAME, VOLUME, FOLDER = 0x0F, 0x08, 0x10
SHORT_NAME = re.compile(rb"[^\x00-\x20\"*+,./:;<=>?\[\\\]|a-z\x7f]")
MAX_FOLDER = 1 << 21        # 65,536 entries of 32 bytes


def dos_time(date, clock, hundredths=0):
    """Seconds since 1970. FAT keeps local time without a time zone."""
    if not date:
        return None
    try:
        return int(time.mktime((1980 + (date >> 9), date >> 5 & 15, date & 31, clock >> 11,
                                clock >> 5 & 63, (clock & 31) * 2 + hundredths // 100,
                                0, 0, -1)))
    except (ValueError, OverflowError):
        return None


def checksum(name):
    total = 0
    for c in name:
        total = ((total & 1) << 7) + (total >> 1) + c & 0xFF
    return total


def first_letter(rest, wanted):
    """The first byte of an 8.3 name that gives the checksum its long name has."""
    return next(c for c in range(256) if checksum(bytes([c]) + rest) == wanted)


class ClusterFS(Filesystem):
    """What FAT and exFAT share."""

    heap = 0            # where cluster 2 starts, in bytes
    fat_start = 0

    def read_blocks(self, block, count):
        return self.dev.read(self.heap + (block - 2) * self.block_size, count * self.block_size)

    def chain(self, first, limit):
        """Follow the clusters of a file that exists. Returns (clusters, ended)."""
        found, seen = [], set()
        while self.valid_run(first, 1) and first not in seen and len(found) < limit:
            found.append(first)
            seen.add(first)
            first = self.next_cluster(first)
        return found, first >= self.end_mark

    def folder_data(self, clusters):
        return b"".join(self.read_blocks(c, 1) for c in clusters)

    def rest_of_folder(self, first, looks_right):
        """The clusters of a deleted folder: its first, and what plausibly follows."""
        found = [first]
        while (len(found) + 1) * self.block_size <= MAX_FOLDER:
            data = self.read_blocks(found[-1], 1)
            following = found[-1] + 1
            if not any(data[-32:]) or not self.valid_run(following, 1) \
                    or self.allocated_in(following, 1) \
                    or not looks_right(self.read_blocks(following, 1)):
                break
            found.append(following)
        return found

    def map_in_one_piece(self, item, first):
        """Give a file the clusters after its first, passing over used ones."""
        need = -(-item.size // self.block_size)
        item.map = bmap = BlockMap()
        if self.allocated_in(first, 1):
            item.note = "its space is in use by another file"
            bmap.damaged = True
            return
        have, at, pieces = 0, first, 0
        while have < need and at < self.end_block:
            n = min(need - have, 4096, self.end_block - at)
            if self.allocated_in(at, n):
                if self.allocated_in(at, 1):
                    at += 1
                    continue
                n = next(i for i in range(1, n) if self.allocated_in(at + i, 1))
            pieces += not bmap.runs or bmap.runs[-1][1] + bmap.runs[-1][2] != at
            bmap.add(have, at, n)
            have += n
            at += n
        bmap.damaged = have < need
        if pieces > 1:
            item.note = "other files are in between, so parts may be wrong"

    def rate_guesses(self, guessed, known):
        """Rate files whose clusters are a guess, using the ones that are certain."""
        spans = [(a, a + n, None) for a, n in known]
        spans += [(p, p + c, i) for i in guessed for _, p, c, _ in i.map.runs]
        spans.sort(key=lambda s: s[:2])
        doubtful, widest = set(), (0, 0, None)
        for span in spans:
            if span[0] < widest[1] and span[2] is not widest[2]:
                doubtful |= {id(span[2]), id(widest[2])}
            widest = max(widest, span, key=lambda s: s[1])
        for item in guessed:
            if not item.map.runs:
                item.status = LOST
                continue
            if id(item) in doubtful and not item.note:
                item.note = "overlaps another deleted file, so parts may be wrong"
            item.status = GOOD
            if item.note or item.map.damaged:
                item.status = PARTIAL
                if not item.map.damaged and follows_format(self, item):
                    item.status, item.note = GOOD, ""


class Fat(ClusterFS):
    guesses_pieces = True

    def __init__(self, device, use_backup=False):
        super().__init__(device)
        try:
            self._boot(device.read(0, 512))
        except FsError:
            if not use_backup:
                raise
            self._boot(device.read(6 * 512, 512))
            self.warnings.append("the first sector is damaged; its spare copy was used")

    def _boot(self, boot):
        (sector, per_cluster, reserved, fats, root_entries, small_total) = struct.unpack_from(
            "<HBHBHH", boot, 11)
        fat_size, = struct.unpack_from("<H", boot, 22)
        total = small_total or struct.unpack_from("<I", boot, 32)[0]
        wide = fat_size == 0
        fat_size = fat_size or struct.unpack_from("<I", boot, 36)[0]
        if boot[510:512] != b"\x55\xaa" or sector not in (512, 1024, 2048, 4096) \
                or per_cluster not in (1, 2, 4, 8, 16, 32, 64, 128) or not reserved \
                or fats not in (1, 2) or not fat_size or boot[21] < 0xF0:
            raise FsError("not a FAT filesystem")
        root = (reserved + fats * fat_size) * sector
        self.heap = root + -(-root_entries * 32 // sector) * sector
        self.block_size = per_cluster * sector
        clusters = (total * sector - self.heap) // self.block_size
        if clusters < 1 or wide != (root_entries == 0):
            raise FsError("not a FAT filesystem")
        self.bits_per_entry = 32 if wide else 16 if clusters >= 4085 else 12
        clusters = min(clusters, fat_size * sector * 8 // self.bits_per_entry - 2)
        self.fs_type = f"fat{self.bits_per_entry}"
        self.first_block, self.end_block = 2, clusters + 2
        self.end_mark = {12: 0xFF8, 16: 0xFFF8, 32: 0x0FFFFFF8}[self.bits_per_entry]
        self.fat_start = reserved * sector
        self.root_cluster = struct.unpack_from("<I", boot, 44)[0] if wide else 0
        self.root_area = (root, root_entries * 32)
        self.label = boot[71 if wide else 43:][:11].decode("cp437").strip().replace("NO NAME", "")

    @classmethod
    def probe(cls, device):
        fs = cls(device)
        return fs.fs_type, fs.label, fs.size

    def info(self):
        return [("Clusters", f"numbered with {self.bits_per_entry} bits")]

    def _entries(self, first, count):
        if self.bits_per_entry == 12:
            data = self.dev.read(self.fat_start + first * 3 // 2, count * 3 // 2 + 3)
            base = first * 3 // 2
            out = []
            for c in range(first, first + count):
                value = int.from_bytes(data[c * 3 // 2 - base:][:2], "little")
                out.append(value >> 4 if c & 1 else value & 0xFFF)
            return out
        width = self.bits_per_entry // 8
        out = array("I" if width == 4 else "H")
        out.frombytes(self.dev.read(self.fat_start + first * width, count * width))
        return [v & 0x0FFFFFFF for v in out] if width == 4 else out

    def next_cluster(self, cluster):
        return self._entries(cluster, 1)[0]

    def group_bits(self, group):
        first = self.first_block + group * self.group_size
        count = min(self.group_size, self.end_block - first)
        return int("".join("1" if v else "0" for v in self._entries(first, count))[::-1], 2)

    # -- folders -----------------------------------------------------------

    @staticmethod
    def _looks_like_folder(data):
        """True if these could be more entries of a folder."""
        used = 0
        for at in range(0, len(data), 32):
            entry = data[at:at + 32]
            if entry[0] == 0:
                return used > 0 and not any(data[at:])
            if entry[11] == LONG_NAME:
                if entry[12] or entry[26] or entry[27]:
                    return False
            elif entry[11] & 0xC0 or entry[12] & ~0x18 or not all(
                    c == 0x20 or SHORT_NAME.match(bytes([c])) for c in entry[1:11]):
                return False
            used += 1
        return True

    def _long_name(self, data, at, deleted):
        """(long name or None, first byte of the short name)."""
        short = data[at:at + 11]
        parts, want = [], None
        back = at - 32
        while back >= 0 and len(parts) < 20:
            slot = data[back:back + 32]
            if slot[11] != LONG_NAME or slot[12] or (slot[0] == DELETED) != deleted:
                break
            if want is None:
                want = slot[13]
            if slot[13] != want or not deleted and slot[0] & 0x3F != len(parts) + 1:
                break
            piece = (slot[1:11] + slot[14:26] + slot[28:32]).decode("utf-16-le", "surrogatepass")
            parts.append(piece)
            if "\0" in piece or not deleted and slot[0] & 0x40:
                break
            back -= 32
        if want is None:
            return None, short[0]
        letter = first_letter(short[1:], want) if deleted else short[0]
        if not SHORT_NAME.match(bytes([letter])) or not deleted and checksum(short) != want:
            return None, short[0]
        return "".join(parts).split("\0")[0], letter

    def entries(self, data):
        """Yield (offset, deleted, name, exact, attributes, first cluster, size, entry)."""
        for at in range(0, len(data) - 31, 32):
            entry = data[at:at + 32]
            if entry[0] == 0:
                # Everything after this was never used, but may be left from
                # an earlier folder on some systems; it is not trusted.
                return
            attributes = entry[11]
            if attributes & 0x3F == LONG_NAME or attributes & VOLUME or entry[0] == 0x2E:
                continue
            deleted = entry[0] == DELETED
            name, letter = self._long_name(data, at, deleted)
            exact = True
            if not name:
                exact = letter != DELETED
                letter = {DELETED: 0x5F, 0x05: 0xE5}.get(letter, letter)
                stem = (bytes([letter]) + entry[1:8]).decode("cp437").rstrip()
                ext = entry[8:11].decode("cp437").rstrip()
                if entry[12] & 0x08:
                    stem = stem.lower()
                if entry[12] & 0x10:
                    ext = ext.lower()
                name = stem + ("." + ext if ext else "")
            low, size = struct.unpack_from("<HI", entry, 26)
            high = struct.unpack_from("<H", entry, 20)[0] if self.bits_per_entry == 32 else 0
            yield (at, deleted, name.encode("utf-8", "replace"), exact, attributes,
                   high << 16 | low, size, entry)

    def _is_folder_start(self, cluster):
        """A folder begins with an entry for itself."""
        if not self.valid_run(cluster, 1):
            return False
        data = self.read_blocks(cluster, 1)[:64]
        low, = struct.unpack_from("<H", data, 26)
        high, = struct.unpack_from("<H", data, 20)
        here = high << 16 | low if self.bits_per_entry == 32 else low
        return data[:11] == b".          " and data[32:43] == b"..         " and here == cluster

    def _first_cluster(self, first, is_folder, name, near):
        """Windows clears the upper half of the number on FAT32. Work it out again."""
        if self.bits_per_entry != 32 or first >> 16 or not first or self.end_block <= 1 << 16:
            return first, False
        options = [h << 16 | first for h in range((self.end_block >> 16) + 1)]
        options = [c for c in options if self.valid_run(c, 1)]
        if is_folder:
            return next(((c, c != first) for c in options if self._is_folder_start(c)),
                        (first, False))
        magic = [(o, m) for o, m, e, _ in SIGNATURES
                 if name.lower().endswith(b"." + e.encode())]
        options = [c for c in options if not self.allocated_in(c, 1)]
        if magic:
            for c in options:
                head = self.read_blocks(c, 1)
                if any(head[o:o + len(m)] == m for o, m in magic):
                    return c, c != first
        elif len(options) > 1:
            # No signature to go by: take the one with data nearest its folder.
            for c in sorted(options, key=lambda c: abs(c - near)):
                if any(self.read_blocks(c, 1)):
                    return c, True
        return first, False

    def scan(self, progress=None):
        items, live, known, seen = {}, set(), [], set()
        self.remarks = {}
        start, length = self.root_area
        if self.bits_per_entry == 32:
            root = self.folder_data(self.chain(self.root_cluster, MAX_FOLDER // 32)[0])
            where = self.root_cluster
        else:
            root, where = self.dev.read(start, length), 0
        queue = [(root, b"/", False, where)]
        done = 0
        while queue:
            data, path, gone, near = queue.pop()
            done += 1
            if progress:
                progress("folders", done, done + len(queue))
            for at, deleted, name, exact, attributes, first, size, entry in self.entries(data):
                is_folder = bool(attributes & FOLDER)
                guessed = False
                if deleted:
                    first, guessed = self._first_cluster(first, is_folder, name, near)
                if not deleted and not gone:
                    live.add(first)
                    if is_folder and first not in seen and self.valid_run(first, 1):
                        seen.add(first)
                        clusters, _ = self.chain(first, MAX_FOLDER // self.block_size + 1)
                        queue.append((self.folder_data(clusters), path + name + b"/", False,
                                      first))
                    continue
                self._add(items, path + name, exact, is_folder, first, size, entry, guessed)
                if is_folder and first not in seen and self._is_folder_start(first) \
                        and not self.allocated_in(first, 1):
                    seen.add(first)
                    clusters = self.rest_of_folder(first, self._looks_like_folder)
                    known.extend((c, 1) for c in clusters)
                    queue.append((self.folder_data(clusters), path + name + b"/", True, first))
        # A renamed or moved file leaves a deleted entry for data that still exists.
        found = [i for (first, *_), i in items.items() if first not in live or not first]
        self.rate_guesses([i for i in found if i.map], known)
        for item in found:
            item.note = "; ".join([*self.remarks.get(item.ino, ()),
                                   *([item.note] if item.note else [])])
        return in_order(found)

    def _add(self, items, path, exact, is_folder, first, size, entry, guessed):
        key = first, size, path
        if key in items or not is_folder and size and not self.valid_run(first, 1):
            return
        hundredths, ctime, cdate = struct.unpack_from("<BHH", entry, 13)
        mtime, mdate = struct.unpack_from("<HH", entry, 22)
        item = DeletedFile(
            len(items) + 1, first, stat.S_IFDIR if is_folder else stat.S_IFREG, GOOD,
            None if is_folder else size, path, True, None, dos_time(mdate, mtime), "folder")
        notes = [] if exact else ["the first letter of its name is lost"]
        if is_folder or not size:
            item.data = b""
        else:
            self.map_in_one_piece(item, first)
            if guessed and not item.note:
                notes.append("its place on the disk was worked out again")
        items[key] = item
        self.remarks[item.ino] = notes
