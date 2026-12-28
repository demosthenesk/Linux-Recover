# SPDX-License-Identifier: GPL-2.0-or-later
"""Read exFAT and find deleted files on it.

Deleting a file clears one bit in each part of its folder entry and frees its
clusters. Its name, size and first cluster stay, protected by a checksum. The
entry also says if the file is in one piece. If it is not, the list of its
clusters usually survives until other files need the space.
"""

import calendar
import stat
import struct

from .fat import MAX_FOLDER, ClusterFS, dos_time
from .fsbase import GOOD, BlockMap, DeletedFile, FsError, in_order

FILE, STREAM, NAME = 0x85, 0xC0, 0xC1
IN_USE = 0x80
ONE_PIECE = 0x02


def stamp(when, hundredths, zone):
    if zone & 0x80:
        offset = (zone & 0x7F) - (zone << 1 & 0x80)         # quarters of an hour
        try:
            return calendar.timegm((1980 + (when >> 25), when >> 21 & 15, when >> 16 & 31,
                                    when >> 11 & 31, when >> 5 & 63,
                                    (when & 31) * 2 + hundredths // 100)) - offset * 900
        except ValueError:
            return None
    return dos_time(when >> 16, when & 0xFFFF, hundredths)


def set_checksum(data):
    total = 0
    for i, c in enumerate(data):
        if i % 32 == 0:
            c |= IN_USE
        if i not in (2, 3):
            total = ((total & 1) << 15) + (total >> 1) + c & 0xFFFF
    return total


class ExFat(ClusterFS):
    guesses_pieces = True

    def __init__(self, device, use_backup=False):
        super().__init__(device)
        try:
            self._boot(device.read(0, 512))
        except FsError:
            if not use_backup:
                raise
            self._boot(device.read(12 * 512, 512))
            self.warnings.append("the first sector is damaged; its spare copy was used")

    def _boot(self, boot):
        if boot[3:11] != b"EXFAT   " or not 9 <= boot[108] <= 12 or boot[109] > 25 - boot[108]:
            raise FsError("not an exFAT filesystem")
        fat, _, heap, clusters, self.root_cluster = struct.unpack_from("<5I", boot, 80)
        sector = 1 << boot[108]
        self.fs_type = "exfat"
        self.block_size = sector << boot[109]
        self.fat_start, self.heap = fat * sector, heap * sector
        self.first_block, self.end_block = 2, clusters + 2
        self.end_mark = 0xFFFFFFF8
        if not self.valid_run(self.root_cluster, 1):
            raise FsError("the exFAT root folder is outside the disk")
        self.bitmap = None
        self.root = self.folder_data(self.chain(self.root_cluster, 1 << 16)[0])
        for at in range(0, len(self.root), 32):
            entry = self.root[at:at + 32]
            if entry[0] == 0:
                break
            if entry[0] == 0x83:
                self.label = entry[2:2 + 2 * min(entry[1], 11)].decode("utf-16-le", "replace")
            elif entry[0] == 0x81 and not entry[1] & 1:
                first, size = struct.unpack_from("<IQ", entry, 20)
                need = -(-size // self.block_size)
                if not self.valid_run(first, need):
                    raise FsError("the exFAT allocation bitmap is damaged")
                self.bitmap = self.chain(first, need)[0]
                if len(self.bitmap) < need:
                    self.bitmap = list(range(first, first + need))
        if not self.bitmap:
            raise FsError("the exFAT allocation bitmap is missing")

    @classmethod
    def probe(cls, device):
        fs = cls(device)
        return fs.fs_type, fs.label, fs.size

    def next_cluster(self, cluster):
        return struct.unpack("<I", self.dev.read(self.fat_start + cluster * 4, 4))[0]

    def group_bits(self, group):
        pos, left, out = group * self.group_size // 8, self.group_size // 8, []
        while left and pos < len(self.bitmap) * self.block_size:
            index, inside = divmod(pos, self.block_size)
            n = min(left, self.block_size - inside)
            out.append(self.dev.read(
                self.heap + (self.bitmap[index] - 2) * self.block_size + inside, n))
            pos += n
            left -= n
        count = min(self.group_size, self.end_block - 2 - group * self.group_size)
        return int.from_bytes(b"".join(out), "little") & (1 << count) - 1

    @staticmethod
    def _looks_like_folder(data):
        kinds = {data[at] | IN_USE for at in range(0, len(data), 32)
                 if data[at]}
        return bool(kinds) and kinds <= {FILE, STREAM, NAME, 0xA0, 0xE0, 0xE1}

    @staticmethod
    def entries(data):
        """Yield (deleted, name, attributes, stream flags, first, size, times)."""
        at = 0
        while at + 96 <= len(data):
            kind = data[at]
            count = data[at + 1]
            at += 32
            if kind | IN_USE != FILE or not 2 <= count <= 18:
                continue
            entry = data[at - 32:at + count * 32]
            if len(entry) < (count + 1) * 32 or entry[32] | IN_USE != STREAM \
                    or struct.unpack_from("<H", entry, 2)[0] != set_checksum(entry):
                continue
            names = b"".join(entry[i + 2:i + 32] for i in range(64, len(entry), 32)
                             if entry[i] | IN_USE == NAME)
            name = names[:entry[35] * 2].decode("utf-16-le", "replace")
            attributes, = struct.unpack_from("<H", entry, 4)
            modified, = struct.unpack_from("<I", entry, 12)
            valid, first, size = struct.unpack_from("<Q4xIQ", entry, 40)
            if name:
                yield (not kind & IN_USE, name.encode("utf-8", "replace"), attributes, entry[33],
                       first, size, valid, stamp(modified, entry[21], entry[23]))
            at += count * 32

    def _clusters(self, first, size, flags):
        need = -(-size // self.block_size)
        if flags & ONE_PIECE:
            return list(range(first, min(first + need, self.end_block)))
        return self.chain(first, need)[0]

    def scan(self, progress=None):
        items, live, known, guessed, sure, seen = {}, set(), [], [], [], set()
        queue, done = [(self.root, b"/", False)], 0
        while queue:
            data, path, gone = queue.pop()
            done += 1
            if progress:
                progress("folders", done, done + len(queue))
            for deleted, name, attributes, flags, first, size, valid, modified in \
                    self.entries(data):
                is_folder = bool(attributes & 0x10)
                usable = size and self.valid_run(first, 1)
                if not deleted and not gone:
                    live.add(first)
                    if is_folder and usable and first not in seen:
                        seen.add(first)
                        queue.append((self.folder_data(self._clusters(first, size, flags)),
                                      path + name + b"/", False))
                    continue
                key = first, size, path + name
                if key in items:
                    continue
                item = items[key] = DeletedFile(
                    len(items) + 1, first, stat.S_IFDIR if is_folder else stat.S_IFREG, GOOD,
                    None if is_folder else size, path + name, True, None, modified, "folder")
                if is_folder:
                    item.data = b""
                    if usable and size <= MAX_FOLDER * 128 and first not in seen \
                            and not self.allocated_in(first, 1):
                        seen.add(first)
                        clusters = [c for c in self._clusters(first, size, flags)
                                    if not self.allocated_in(c, 1)]
                        known.extend((c, 1) for c in clusters)
                        queue.append((self.folder_data(clusters), path + name + b"/", True))
                elif not size:
                    item.data = b""
                elif usable:
                    (sure if self._map(item, first, flags) else guessed).append(item)
                    if valid < size:
                        # What comes after was reserved but never written.
                        item.map.runs = self._written(item.map.runs, valid)
                else:
                    item.status, item.note = "lost", "its place on the disk is not valid"
        # A renamed or moved file leaves a deleted entry for data that still exists.
        moved = {id(i) for (first, *_), i in items.items() if first and first in live}
        sure = [i for i in sure if id(i) not in moved]
        guessed = [i for i in guessed if id(i) not in moved]
        self.rate(sorted(sure, key=lambda i: -(i.modified_at or 0)))
        known += [(p, c) for i in sure for _, p, c, _ in i.map.runs]
        self.rate_guesses(guessed, known)
        return in_order(i for i in items.values() if id(i) not in moved)

    def _written(self, runs, valid):
        end = -(-valid // self.block_size)
        out = []
        for logical, physical, count, _ in runs:
            n = max(min(count, end - logical), 0)
            if n:
                out.append((logical, physical, n, False))
            if n < count:
                out.append((logical + n, physical + n, count - n, True))
        return out

    def _map(self, item, first, flags):
        """Returns False if where the file continues had to be guessed."""
        need = -(-item.size // self.block_size)
        if flags & ONE_PIECE:
            item.map = BlockMap()
            if self.valid_run(first, need):
                item.map.add(0, first, need)
            else:
                item.map.damaged = True
            return True
        clusters, ended = self.chain(first, need + 1)
        if len(clusters) == need and ended:
            item.map = BlockMap()
            for i, cluster in enumerate(clusters):
                item.map.add(i, cluster, 1)
            return True
        self.map_in_one_piece(item, first)
        item.note = item.note or "the list of its pieces is gone, so parts may be wrong"
        return False
