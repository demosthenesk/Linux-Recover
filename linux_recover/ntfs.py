# SPDX-License-Identifier: GPL-2.0-or-later
"""Read NTFS and find deleted files on it.

Every file has a record in the master file table (MFT). Deleting it only marks
the record as free, so its name, size, times and the list of its pieces stay
until a new file takes the record. Some systems do remove the name from the
record. Then it is looked for in what is left of old folder entries.
"""

import stat
import struct
from collections import defaultdict

from .fsbase import GOOD, LOST, BlockMap, DeletedFile, Filesystem, FsError, in_order

STANDARD, FILE_NAME, LABEL, DATA = 0x10, 0x30, 0x60, 0x80
INDEX_ROOT, INDEX, REPARSE = 0x90, 0xA0, 0xC0
END = 0xFFFFFFFF
COMPRESSED, ENCRYPTED = 0x0001, 0x4000
ROOT, FIRST_USER = 5, 16
RECORDS_AT_ONCE = 1024
SYMLINK = 0xA000000C
WOF = 0x80000017                    # packed by "compact /exe"
LINUX_LINK = b"IntxLNK\x01"


def file_time(value):
    """Windows counts tenths of a microsecond since 1601."""
    seconds = value // 10_000_000 - 11_644_473_600
    return seconds if 0 < seconds < 1 << 33 else None


def fix_up(data, sector=512):
    """Undo the marks NTFS leaves at the end of each sector. None if torn."""
    at, count = struct.unpack_from("<HH", data, 4)
    if count < 2 or at + 2 * count > len(data) or (count - 1) * sector > len(data):
        return None
    data = bytearray(data)
    mark = data[at:at + 2]
    for i in range(1, count):
        end = i * sector
        if data[end - 2:end] != mark:
            return None
        data[end - 2:end] = data[at + 2 * i:at + 2 * i + 2]
    return bytes(data)


def parse_runs(data, vcn=0):
    """[(vcn, lcn or None for a gap, count)] and whether the list was sound."""
    runs, at, lcn = [], 0, 0
    while at < len(data) and data[at]:
        a, b = data[at] & 15, data[at] >> 4
        if not 1 <= a <= 8 or b > 8 or at + 1 + a + b > len(data):
            return runs, False
        count = int.from_bytes(data[at + 1:at + 1 + a], "little")
        if not count or count >> 48:
            return runs, False
        if b:
            lcn += int.from_bytes(data[at + 1 + a:at + 1 + a + b], "little", signed=True)
        runs.append((vcn, lcn if b else None, count))
        vcn += count
        at += 1 + a + b
    return runs, True


class Attribute:
    def __init__(self, record, at, length):
        self.type, = struct.unpack_from("<I", record, at)
        self.resident = not record[at + 8]
        name_len, name_at, self.flags = record[at + 9], *struct.unpack_from("<HH", record, at + 10)
        self.name = record[at + name_at:at + name_at + 2 * name_len]
        self.data, self.runs, self.sound, self.start = b"", [], True, 0
        if self.resident:
            size, where = struct.unpack_from("<IH", record, at + 16)
            self.size = size
            if where + size <= length:
                self.data = record[at + where:at + where + size]
            else:
                self.sound = False
            return
        self.start, last, where = struct.unpack_from("<QQH", record, at + 16)
        self.size, self.written = struct.unpack_from("<QQ", record, at + 48) \
            if length >= 64 and not self.start else (0, 0)
        self.runs, self.sound = parse_runs(record[at + where:at + length], self.start)
        self.last = last


class Record:
    def __init__(self, number, data):
        self.number = number
        self.sequence, self.links, first, self.flags, used = struct.unpack_from("<HHHHI", data, 16)
        base, = struct.unpack_from("<Q", data, 32)
        self.base, self.base_sequence = base & (1 << 48) - 1, base >> 48
        self.in_use = bool(self.flags & 1)
        self.is_folder = bool(self.flags & 2)
        self.attributes, at = [], first
        while at + 24 <= len(data):
            kind, length = struct.unpack_from("<II", data, at)
            if kind == END or length < 24 or length % 8 or at + length > len(data):
                break
            try:
                self.attributes.append(Attribute(data, at, length))
            except struct.error:
                break
            at += length

    def all(self, kind):
        return [a for a in self.attributes if a.type == kind]

    @property
    def keys(self):
        """The numbers other records may have used for this file.

        Windows adds one to the sequence when it deletes a file. The Linux
        kernel does so only when the record is used again.
        """
        if self.in_use:
            return [(self.number, self.sequence)]
        return [(self.number, self.sequence - 1 if self.sequence > 1 else 0xFFFF),
                (self.number, self.sequence)]


class Name:
    """A file name, as stored in a record and in folder entries."""

    def __init__(self, data):
        parent, = struct.unpack_from("<Q", data)
        self.parent, self.parent_sequence = parent & (1 << 48) - 1, parent >> 48
        self.modified = file_time(struct.unpack_from("<Q", data, 16)[0])
        self.size, self.flags = struct.unpack_from("<QI", data, 48)
        self.space = data[65]           # 2 means a short name made for DOS
        self.text = data[66:66 + 2 * data[64]].decode("utf-16-le", "surrogatepass")
        self.bytes = self.text.encode("utf-8", "replace")
        self.is_folder = bool(self.flags & 0x10000000)


class Ntfs(Filesystem):
    def __init__(self, device, use_backup=False):
        super().__init__(device)
        try:
            self._boot(device.read(0, 512))
        except FsError:
            if not use_backup:
                raise
            self._boot(device.read((device.size // 512 - 1) * 512, 512))
            self.warnings.append("the first sector is damaged; its spare copy was used")
        self.fs_type = "ntfs"
        self.mft = [(0, self.mft_start, -(-self.record_size * 16 // self.block_size) or 1)]
        self.mft_records = 16
        table = self.record(0)
        if not table or not table.all(DATA):
            raise FsError("the NTFS master file table cannot be read")
        data = [a for a in table.all(DATA) if not a.name]
        self.mft = data[0].runs
        self.mft_records = data[0].size // self.record_size
        self._rest_of_table()
        bitmap = self.record(6)
        found = [a for a in bitmap.all(DATA) if not a.name] if bitmap else []
        if not found or found[0].resident:
            raise FsError("the NTFS map of used space cannot be read")
        self.bitmap = found[0].runs
        volume = self.record(3)
        for a in volume.all(LABEL) if volume else ():
            self.label = a.data.decode("utf-16-le", "replace")

    def _boot(self, boot):
        sector, per_cluster = struct.unpack_from("<HB", boot, 11)
        if per_cluster > 128:
            per_cluster = 1 << 256 - per_cluster
        if boot[3:11] != b"NTFS    " or sector not in (256, 512, 1024, 2048, 4096) \
                or not per_cluster or per_cluster & per_cluster - 1:
            raise FsError("not an NTFS filesystem")
        sectors, self.mft_start = struct.unpack_from("<QQ", boot, 40)
        record, index = struct.unpack_from("<b3xb", boot, 64)
        self.block_size = sector * per_cluster
        self.record_size = 1 << -record if record < 0 else record * self.block_size
        self.index_size = 1 << -index if index < 0 else index * self.block_size
        self.end_block = sectors // per_cluster
        if self.record_size not in (512, 1024, 2048, 4096) or not self.end_block \
                or not 512 <= self.index_size <= 1 << 16:
            raise FsError("not an NTFS filesystem")

    @classmethod
    def probe(cls, device):
        fs = cls(device)
        return fs.fs_type, fs.label, fs.size

    def info(self):
        return [("MFT", f"{self.mft_records} records of {self.record_size} bytes")]

    # -- the master file table ---------------------------------------------

    def _rest_of_table(self):
        """A table in very many pieces continues in other records."""
        seen = {0}
        while True:
            have = sum(c for _, _, c in self.mft) * self.block_size // self.record_size
            if have >= self.mft_records:
                return
            for number in range(min(have, self.mft_records)):
                if number in seen or number >= 4096:
                    continue
                seen.add(number)
                r = self.record(number)
                if r and r.in_use and r.base == 0 and r.base_sequence:
                    more = [a for a in r.all(DATA) if not a.name and a.start == self.mft[-1][0]
                            + self.mft[-1][2]]
                    if more:
                        self.mft = self.mft + more[0].runs
                        break
            else:
                self.warnings.append("part of the master file table could not be found")
                self.mft_records = have
                return

    def _read_runs(self, runs, pos, length):
        """Read from a list of runs. Gaps read as zeros."""
        out, bs = [], self.block_size
        for vcn, lcn, count in runs:
            start, end = vcn * bs, (vcn + count) * bs
            if start <= pos < end and length > 0:
                n = min(length, end - pos)
                out.append(bytes(n) if lcn is None else self.dev.read(lcn * bs + pos - start, n))
                pos += n
                length -= n
        if length > 0:
            raise EOFError("a file on the NTFS disk ends too early")
        return b"".join(out)

    def record(self, number):
        try:
            data = self._read_runs(self.mft, number * self.record_size, self.record_size)
        except EOFError:
            return None
        return self._parse(number, data)

    def _parse(self, number, data):
        if data[:4] != b"FILE":
            return None
        data = fix_up(data)
        return Record(number, data) if data else None

    def records(self, progress):
        for first in range(0, self.mft_records, RECORDS_AT_ONCE):
            if progress:
                progress("inodes", first, self.mft_records)
            count = min(RECORDS_AT_ONCE, self.mft_records - first)
            size = self.record_size
            try:
                data = self._read_runs(self.mft, first * size, count * size)
            except EOFError:
                self.warnings.append("part of the master file table cannot be read")
                continue
            for i in range(count):
                record = self._parse(first + i, data[i * size:(i + 1) * size])
                if record:
                    yield record

    def group_bits(self, group):
        size = self.group_size // 8
        count = min(self.group_size, self.end_block - group * self.group_size)
        data = self._read_runs(self.bitmap, group * size, -(-count // 8))
        return int.from_bytes(data, "little") & (1 << count) - 1

    # -- deleted files -----------------------------------------------------

    def _names_in(self, data):
        """Yield (record, sequence, Name) from the raw bytes of a folder's index."""
        # The key of an entry is a file name: find its length and check the rest.
        for at in range(0, len(data) - 82, 8):
            size, key = struct.unpack_from("<HH", data, at + 8)
            if not 68 <= key <= 576 or not (size == 0 or key + 16 <= size <= key + 32) \
                    or at + 16 + key > len(data):
                continue
            length = data[at + 16 + 64]
            if not length or key != 66 + 2 * length or data[at + 16 + 65] > 3:
                continue
            ref, = struct.unpack_from("<Q", data, at)
            try:
                name = Name(data[at + 16:at + 16 + key])
            except UnicodeDecodeError:
                continue
            if "\0" in name.text or "/" in name.text or not name.modified:
                continue
            yield ref & (1 << 48) - 1, ref >> 48, name

    def _more(self, r):
        """The other records of a file that needs several."""
        return next((self._parts[key] for key in r.keys if key in self._parts), [])

    def _index_data(self, folder):
        for a in [a for r in [folder, *self._more(folder)] for a in r.attributes]:
            if a.type == INDEX_ROOT:
                yield a.data
            elif a.type == INDEX and a.runs:
                for _, lcn, count in a.runs:
                    if lcn is None or not self.valid_run(lcn, count):
                        continue
                    if not folder.in_use and self.allocated_in(lcn, count):
                        continue
                    data = self.read_blocks(lcn, count)
                    for at in range(0, len(data) - self.index_size + 1, self.index_size):
                        block = data[at:at + self.index_size]
                        if block[:4] == b"INDX":
                            yield fix_up(block) or block

    def scan(self, progress=None):
        parts, folders, gone = defaultdict(list), {}, []
        for r in self.records(progress):
            if r.base:
                parts[r.base, r.base_sequence].append(r)
                continue
            if r.is_folder:
                folders[r.number] = r
            if not r.in_use and r.number >= FIRST_USER and r.attributes:
                gone.append(r)
        self._parts = parts

        names = {}
        for r in [*folders.values(), *gone]:
            texts = [Name(a.data) for p in [r, *self._more(r)] for a in p.all(FILE_NAME)
                     if len(a.data) >= 68]
            if texts:
                names[r.number] = min(texts, key=lambda n: n.space == 2)
        # Old folder entries, for names that the records do not have any more.
        listed = {key for r in gone for key in r.keys}
        for i, r in enumerate(folders.values()):
            if progress:
                progress("folders", i, len(folders))
            try:
                for data in self._index_data(r):
                    for number, sequence, name in self._names_in(data):
                        # An entry left in reused space may be from another folder.
                        if (number, sequence) in listed and (
                                number not in names or names[number].space == 2 != name.space):
                            names[number] = name
            except (EOFError, OSError):
                self.warnings.append(f"folder {r.number} cannot be read")

        def path_of(number, depth=0):
            name = names.get(number)
            if name is None:
                return None, False
            if name.parent == ROOT:
                return b"/" + name.bytes, True
            parent = folders.get(name.parent)
            if depth > 200 or not parent or \
                    (name.parent, name.parent_sequence) not in parent.keys:
                return name.bytes, False
            above, complete = path_of(name.parent, depth + 1)
            return (above + b"/" + name.bytes, complete) if above else (name.bytes, False)

        items = [self._item(r, names.get(r.number), *path_of(r.number)) for r in gone]
        items = [i for i in items if i]
        if any(i.path is None for i in items):
            self.warnings.append("some names were erased when the files were deleted, which "
                                 "Linux does on NTFS; those files are listed without a name")
        self.rate(sorted(items, key=lambda i: -(i.modified_at or 0)))
        return in_order(items)

    def _item(self, r, name, path, complete):
        attributes = [a for p in [r, *self._more(r)] for a in p.attributes]
        times = next((a.data for a in attributes if a.type == STANDARD and len(a.data) >= 36), None)
        modified = file_time(struct.unpack_from("<Q", times, 8)[0]) if times else \
            name.modified if name else None
        item = DeletedFile(r.number, r.sequence, stat.S_IFDIR if r.is_folder else stat.S_IFREG,
                           LOST, None, path, complete, None, modified, "record")
        if r.is_folder:
            item.data = b""
            return item
        data = [a for a in attributes if a.type == DATA and not a.name]
        reparse = next((a.data for a in attributes if a.type == REPARSE and a.resident), b"")
        if len(reparse) >= 20 and struct.unpack_from("<I", reparse)[0] == SYMLINK:
            at, length = struct.unpack_from("<HH", reparse, 8)
            target = reparse[20 + at:20 + at + length].decode("utf-16-le", "replace")
            item.type, item.data = stat.S_IFLNK, target.replace("\\", "/").encode()
            item.size = len(item.data)
            return item
        if not data:
            if path is None:
                return None             # an empty record with nothing to say
            item.note = "its data is not recorded any more"
            return item
        first = min(data, key=lambda a: a.start)
        item.size = first.size
        if len(reparse) >= 4 and struct.unpack_from("<I", reparse)[0] == WOF:
            item.unsupported, item.note = True, "packed by Windows, which cannot be read"
        elif first.flags & ENCRYPTED:
            item.unsupported, item.note = True, "encrypted"
        elif first.flags & COMPRESSED and not first.resident:
            item.decode = read_compressed
        if first.resident:
            item.data = first.data
            if not first.sound:
                item.data, item.note = None, "its record is damaged"
            elif first.data[:8] == LINUX_LINK:
                item.type = stat.S_IFLNK
                item.data = first.data[8:].decode("utf-16-le", "replace").encode()
                item.size = len(item.data)
            return item
        item.map = bmap = BlockMap()
        if first.start:
            bmap.damaged, item.size = True, first.last * self.block_size
        need, have = -(-item.size // self.block_size), 0
        for a in sorted(data, key=lambda a: a.start):
            if a.resident or a.start > have:
                bmap.damaged = True
            for vcn, lcn, count in a.runs:
                if lcn is not None and vcn < (need if not item.decode else vcn + 1):
                    if not item.decode:
                        count = min(count, need - vcn)
                    if self.valid_run(lcn, count):
                        bmap.add(vcn, lcn, count)
                    else:
                        bmap.damaged = True
                have = max(have, vcn + count)
            bmap.damaged |= not a.sound
        bmap.damaged |= have < need
        written = getattr(first, "written", item.size)
        if written < item.size and not item.decode:
            # What comes after was reserved but never written.
            end = -(-written // self.block_size)
            runs, bmap.runs = bmap.runs, []
            for logical, physical, count, _ in runs:
                n = max(min(count, end - logical), 0)
                if n:
                    bmap.runs.append((logical, physical, n, False))
                if n < count:
                    bmap.runs.append((logical + n, physical + n, count - n, True))
        return item


def unpack(data, size):
    """LZNT1, the packing NTFS uses for compressed files."""
    out, at = bytearray(), 0
    while at + 2 <= len(data) and len(out) < size:
        head, = struct.unpack_from("<H", data, at)
        if not head:
            break
        at += 2
        end = at + (head & 0xFFF) + 1
        if end > len(data):
            raise ValueError("compressed data ends too early")
        if not head & 0x8000:
            out += data[at:end]
            at = end
            continue
        begin = len(out)
        while at < end:
            flags = data[at]
            at += 1
            for bit in range(8):
                if at >= end:
                    break
                if not flags >> bit & 1:
                    out.append(data[at])
                    at += 1
                    continue
                token = data[at] | (data[at + 1] << 8 if at + 1 < end else 0)
                at += 2
                shift = 12
                here = len(out) - begin - 1
                while here >= 16:
                    here >>= 1
                    shift -= 1
                back, count = (token >> shift) + 1, (token & (1 << shift) - 1) + 3
                if back > len(out) - begin:
                    raise ValueError("compressed data is damaged")
                for _ in range(count):
                    out.append(out[-back])
        if len(out) - begin < 4096 and len(out) < size:
            out += bytes(4096 - (len(out) - begin))
    return bytes(out[:size])


def read_compressed(fs, item):
    """Yield (position, bytes). Data is packed in units of 16 clusters."""
    unit = 16
    clusters = {l + i: p + i for l, p, c, _ in item.map.runs for i in range(c)}
    for start in range(0, -(-item.size // fs.block_size), unit):
        held = [clusters[c] for c in range(start, start + unit) if c in clusters]
        if not held or any(fs.allocated_in(p, 1) for p in held):
            continue
        pos = start * fs.block_size
        size = min(unit * fs.block_size, item.size - pos)
        data = b"".join(fs.read_blocks(p, 1) for p in held)
        try:
            yield pos, data[:size] if len(held) == unit else unpack(data, size)
        except (ValueError, IndexError):
            continue
