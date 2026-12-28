# SPDX-License-Identifier: GPL-2.0-or-later
"""Find files in free space by what their contents look like.

This is for deletions that left no block locations. It cannot restore names,
and in general it finds a file only if its blocks are in order on the disk.
Every format is followed from start to end, checking checksums where it has
them, so that a file is saved only when its end is known.

ext2 and ext3 leave one more clue. The kernel wipes a deleted inode, but the
separate blocks that list where a larger file continues are only freed. Those
are found first, and used to follow files that are in several pieces.
"""

import codecs
import re
import struct
import zlib
from collections import OrderedDict

CHUNK = 1 << 16
MIB = 1 << 20


class Bad(Exception):
    """The data does not follow the format."""


class FreeSpace:
    """Which blocks are free, less the ones already matched to a file."""

    def __init__(self, fs, taken=()):
        self.fs = fs
        self.first, self.per_group = fs.first_block, fs.group_size
        self.taken = {}
        self._maps = OrderedDict()
        for physical, count in taken:
            self.take(physical, count)

    def group_map(self, group):
        """One byte per block: b"0" free, b"1" used."""
        used = self._maps.get(group)
        if used is None:
            n = min(self.per_group, self.fs.end_block - self.first - group * self.per_group)
            bits = self.fs.cached_bits(group)
            used = bytearray(format(bits & (1 << n) - 1, f"0{n}b")[::-1].encode())
            for a, b in self.taken.get(group, ()):
                used[a:b] = b"1" * (b - a)
            self._maps[group] = used
            if len(self._maps) > 32:
                self._maps.popitem(last=False)
        return used

    def take(self, physical, count):
        while count > 0:
            group, index = divmod(physical - self.first, self.per_group)
            n = min(count, self.per_group - index)
            self.taken.setdefault(group, []).append((index, index + n))
            if group in self._maps:
                self._maps[group][index:index + n] = b"1" * n
            physical += n
            count -= n

    def next_free(self, block):
        """The first free block at or after this one, or None."""
        group, index = divmod(block - self.first, self.per_group)
        while 0 <= group < self.fs.group_count:
            found = self.group_map(group).find(b"0", index)
            if found >= 0:
                return self.first + group * self.per_group + found
            group, index = group + 1, 0
        return None


class Stream:
    """A possible file: the free blocks from `start` on, read as one stream.

    With `known`, the file is exactly those blocks. Otherwise, with `indirect`,
    the places where older kernels put map blocks in between the
    data are stepped over.
    """

    def __init__(self, free, start, indirect=False, known=None):
        self.free, self.fs = free, free.fs
        self.bs = self.fs.block_size
        self.blocks = known or [start]
        self.known = known is not None
        self.indirect = indirect
        self.per_map = self.bs // 4
        self._buffer = (0, b"")

    def _maps_before(self, logical):
        """How many map blocks come right before this data block."""
        n = logical - 12
        if n < 0 or n % self.per_map:
            return 0
        return 1 if n != self.per_map else 2

    def _extend(self, count):
        if self.known:
            return
        while len(self.blocks) < count:
            block = self.blocks[-1] + 1
            skip = self._maps_before(len(self.blocks)) if self.indirect else 0
            for _ in range(skip + 1):
                block = self.free.next_free(block)
                if block is None:
                    return
                block += 1
            self.blocks.append(block - 1)

    def _load(self, pos):
        first = pos // self.bs
        want = first + max(CHUNK // self.bs, 1)
        self._extend(want)
        blocks = self.blocks[first:want]
        parts, i = [], 0
        while i < len(blocks):
            j = i + 1
            while j < len(blocks) and blocks[j] == blocks[j - 1] + 1:
                j += 1
            parts.append(self.fs.read_blocks(blocks[i], j - i))
            i = j
        self._buffer = (first * self.bs, b"".join(parts))

    def read(self, pos, length):
        """Exactly `length` bytes, or Bad at the end of the free space."""
        start, data = self._buffer
        if start <= pos and pos + length <= start + len(data):
            return data[pos - start:pos - start + length]
        out = []
        while length > 0:
            piece = self.some(pos)[:length]
            out.append(piece)
            pos += len(piece)
            length -= len(piece)
        return b"".join(out)

    def some(self, pos):
        """At least one byte from this position."""
        start, data = self._buffer
        if not start <= pos < start + len(data):
            self._load(pos)
            start, data = self._buffer
            if pos >= start + len(data):
                raise Bad
        return data[pos - start:]

    def runs(self, length):
        """The blocks a file of this length uses, as (physical, count)."""
        out = []
        for block in self.blocks[:-(-length // self.bs)]:
            if out and out[-1][0] + out[-1][1] == block:
                out[-1][1] += 1
            else:
                out.append([block, 1])
        return out


# Each check returns (length, extension, verified) or raises Bad. `verified`
# means that checksums or the full structure confirm the contents.

def check_png(s):
    pos = 8
    while True:
        size, kind = struct.unpack(">I4s", s.read(pos, 8))
        if size > 256 * MIB or not kind.isalpha() or (pos == 8) != (kind == b"IHDR"):
            raise Bad
        crc, at, left = zlib.crc32(kind), pos + 8, size
        while left:
            piece = s.some(at)[:left]
            crc = zlib.crc32(piece, crc)
            at += len(piece)
            left -= len(piece)
        if struct.unpack(">I", s.read(at, 4))[0] != crc:
            raise Bad
        pos = at + 4
        if kind == b"IEND":
            return pos, "png", True


def check_jpeg(s):
    pos, frame = 2, False
    while pos < 200 * MIB:
        mark, code = s.read(pos, 2)
        if mark != 0xFF:
            raise Bad
        if code == 0xFF:
            pos += 1
            continue
        if code == 0xD9:
            if not frame:
                raise Bad
            return pos + 2, "jpg", True
        if not 0xC0 <= code <= 0xFE or 0xD0 <= code <= 0xD8:
            raise Bad
        size = struct.unpack(">H", s.read(pos + 2, 2))[0]
        if size < 2:
            raise Bad
        if 0xC0 <= code <= 0xCF and code not in (0xC4, 0xC8, 0xCC):
            frame = True
        pos += 2 + size
        if code != 0xDA:
            continue
        if not frame:
            raise Bad
        while True:                     # compressed data, up to the next marker
            data = s.some(pos)
            at = data.find(b"\xff")
            if at < 0:
                pos += len(data)
            else:
                pos += at
                after = s.read(pos + 1, 1)[0]
                if after == 0 or 0xD0 <= after <= 0xD7:
                    pos += 2
                elif after == 0xFF:
                    pos += 1
                else:
                    break
            if pos > 200 * MIB:
                raise Bad
    raise Bad


def check_gif(s):
    flags = s.read(10, 1)[0]
    pos = 13 + (3 << (flags & 7) + 1 if flags & 0x80 else 0)

    def blocks(pos):
        while size := s.read(pos, 1)[0]:
            pos += 1 + size
        return pos + 1
    images = 0
    while pos < 200 * MIB:
        kind = s.read(pos, 1)[0]
        if kind == 0x3B and images:
            return pos + 1, "gif", True
        if kind == 0x21:
            pos = blocks(pos + 2)
        elif kind == 0x2C:
            flags = s.read(pos + 9, 1)[0]
            pos += 10 + (3 << (flags & 7) + 1 if flags & 0x80 else 0)
            if not 2 <= s.read(pos, 1)[0] <= 8:
                raise Bad
            pos = blocks(pos + 1)
            images += 1
        else:
            raise Bad
    raise Bad


def check_pdf(s):
    pos, tail, best = 0, b"", None
    pattern = re.compile(rb"startxref\s+(\d{1,12})\s+%%EOF(?:\r\n|\r|\n)?")
    while pos < 256 * MIB:
        try:
            data = s.some(pos)
        except Bad:
            break
        text, base = tail + data, pos - len(tail)
        for m in pattern.finditer(text):
            target, end = int(m[1]), base + m.end()
            if not 0 < target < end:
                continue
            here = s.read(target, 20)
            if not (here.startswith(b"xref") or re.match(rb"\d+\s+\d+\s+obj", here)):
                continue
            best = end
            rest = -end % s.bs
            if not any(s.read(end, rest)):
                return end, "pdf", True
        if best and pos - best > 16 * MIB:
            break
        tail = text[-64:]
        pos += len(data)
    if best:
        return best, "pdf", False
    raise Bad


def _inflate(s, pos, wbits, crc=0):
    """Follow a deflate stream. Returns (end, crc, output size)."""
    engine, size = zlib.decompressobj(wbits), 0
    while not engine.eof:
        data = s.some(pos)
        pos += len(data)
        try:
            while data and not engine.eof:
                out = engine.decompress(data, MIB)
                crc, size = zlib.crc32(out, crc), size + len(out)
                data = engine.unconsumed_tail
        except zlib.error:
            raise Bad from None
        if size > 4096 * MIB:
            raise Bad
    return pos - len(engine.unused_data), crc, size


def check_zip(s):
    pos, names, first, verified = 0, [], b"", True
    while True:
        head = s.read(pos, 30)
        if head[:4] != b"PK\x03\x04":
            break
        flags, method, _, crc, packed, size, name_len, extra_len = \
            struct.unpack_from("<HHIIIIHH", head, 6)
        name = s.read(pos + 30, name_len)
        extra = s.read(pos + 30 + name_len, extra_len)
        at, wide = 0, False
        while at + 4 <= len(extra):
            kind, length = struct.unpack_from("<HH", extra, at)
            if kind == 1:
                wide = True
                values = extra[at + 4:at + 4 + length]
                if len(values) >= 16 and packed == 0xFFFFFFFF:
                    size, packed = struct.unpack_from("<QQ", values)
            at += 4 + length
        names.append(name)
        pos += 30 + name_len + extra_len
        if name == b"mimetype" and method == 0:
            first = s.read(pos, min(packed, 80))
        later = flags & 8 and not packed
        if flags & 1:
            if later:
                raise Bad
            pos, verified = pos + packed, False
        elif method == 8:
            end, found, _ = _inflate(s, pos, -15)
            if later:
                crc = None
            elif end != pos + packed:
                raise Bad
            pos = end
            if crc is not None and found != crc:
                raise Bad
        elif later:
            raise Bad
        elif method == 0:
            found, left = 0, packed
            while left:
                piece = s.some(pos)[:left]
                found = zlib.crc32(piece, found)
                pos += len(piece)
                left -= len(piece)
            if found != crc and not flags & 8:
                raise Bad
        else:
            pos, verified = pos + packed, False
        if flags & 8:
            signed = s.read(pos, 4) == b"PK\x07\x08"
            pos += 4 if signed else 0
            if method == 8 and not flags & 1 and \
                    struct.unpack("<I", s.read(pos, 4))[0] != found:
                raise Bad
            pos += 20 if wide else 12
            if wide and s.read(pos, 2) != b"PK":
                pos -= 8
    if not names:
        raise Bad
    while (head := s.read(pos, 46))[:4] == b"PK\x01\x02":
        pos += 46 + sum(struct.unpack_from("<HHH", head, 28))
    if s.read(pos, 4) == b"PK\x06\x06":
        pos += 12 + struct.unpack("<Q", s.read(pos + 4, 8))[0]
        if s.read(pos, 4) != b"PK\x06\x07":
            raise Bad
        pos += 20
    end = s.read(pos, 22)
    if end[:4] != b"PK\x05\x06":
        raise Bad
    pos += 22 + struct.unpack_from("<H", end, 20)[0]
    return pos, _zip_kind(names, first), verified


def _zip_kind(names, mimetype):
    for start, ext in ((b"word/", "docx"), (b"xl/", "xlsx"), (b"ppt/", "pptx")):
        if any(n.startswith(start) for n in names):
            return ext
    for text, ext in ((b"opendocument.text", "odt"), (b"opendocument.spreadsheet", "ods"),
                      (b"opendocument.presentation", "odp"), (b"epub+zip", "epub")):
        if text in mimetype:
            return ext
    if b"AndroidManifest.xml" in names:
        return "apk"
    return "jar" if b"META-INF/MANIFEST.MF" in names else "zip"


def check_gzip(s):
    flags, pos = s.read(3, 1)[0], 10
    if flags & 0xE0:
        raise Bad
    if flags & 4:
        pos += 2 + struct.unpack("<H", s.read(pos, 2))[0]
    for bit in (8, 16):
        if flags & bit:
            while s.read(pos, 1) != b"\0":
                pos += 1
                if pos > CHUNK:
                    raise Bad
            pos += 1
    pos += 2 if flags & 2 else 0
    pos, crc, size = _inflate(s, pos, -15)
    if struct.unpack("<II", s.read(pos, 8)) != (crc, size & 0xFFFFFFFF):
        raise Bad
    return pos + 8, "gz", True


def check_7z(s):
    crc, = struct.unpack("<I", s.read(8, 4))
    head = s.read(12, 20)
    offset, size, next_crc = struct.unpack("<QQI", head)
    if zlib.crc32(head) != crc or not 0 < size < 64 * MIB or offset > 1 << 40:
        raise Bad
    if zlib.crc32(s.read(32 + offset, size)) != next_crc:
        raise Bad
    return 32 + offset + size, "7z", True


def check_sqlite(s):
    head = s.read(0, 100)
    page = struct.unpack_from(">H", head, 16)[0]
    page = 65536 if page == 1 else page
    changes, pages = struct.unpack_from(">II", head, 24)
    if page < 512 or page & (page - 1) or not pages or \
            struct.unpack_from(">I", head, 92)[0] != changes:
        raise Bad
    if head[21:24] != b"\x40\x20\x20" or s.read(100, 1)[0] not in (2, 5, 10, 13):
        raise Bad
    s.read(page * pages - 1, 1)
    return page * pages, "sqlite", False


def check_riff(s):
    size, kind = struct.unpack("<I4s", s.read(4, 8))
    ext = {b"WAVE": "wav", b"AVI ": "avi", b"WEBP": "webp"}.get(kind)
    if not ext or size < 12:
        raise Bad
    pos, end = 12, 8 + size
    while pos + 8 <= end:
        kind, length = struct.unpack("<4sI", s.read(pos, 8))
        if not all(32 <= c < 127 for c in kind):
            raise Bad
        pos += 8 + length + length % 2
    if pos not in (end, end + 1):
        raise Bad
    s.read(end - 1, 1)
    return end, ext, False


BOXES = frozenset((b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"uuid", b"meta",
                   b"moof", b"mfra", b"sidx", b"styp", b"pnot", b"udta", b"emsg", b"prft"))


def check_mp4(s):
    pos, seen = 0, set()
    while True:
        try:
            size, kind = struct.unpack(">I4s", s.read(pos, 8))
            if kind not in BOXES:
                break
            if size == 1:
                size = struct.unpack(">Q", s.read(pos + 8, 8))[0]
            if size < 8:
                break
            s.read(pos + size - 1, 1)
        except Bad:
            break
        seen.add(kind)
        pos += size
    if not (b"moov" in seen or b"meta" in seen) or b"mdat" not in seen:
        raise Bad
    brand = s.read(8, 4)
    if brand in (b"heic", b"heix", b"mif1", b"msf1"):
        return pos, "heic", False
    if brand == b"avif":
        return pos, "avif", False
    return pos, "mov" if brand == b"qt  " else "m4a" if brand == b"M4A " else "mp4", False


CONTROL = re.compile(rb"[\x00-\x08\x0b\x0e-\x1a\x1c-\x1f\x7f]")
TEXT_MINIMUM = 32


def check_text(s):
    """Plain UTF-8 text, up to the zeros that fill a file's last block."""
    decoder = codecs.getincrementaldecoder("utf-8")()
    pos, ended = 0, False
    while pos < 64 * MIB and not ended:
        try:
            block = s.read(pos, s.bs)
        except Bad:
            break
        text = block.rstrip(b"\0")
        ended = len(text) < len(block)
        if CONTROL.search(text):
            ended = False
            break
        try:
            decoder.decode(text, final=ended)
        except UnicodeDecodeError:
            ended = False
            break
        pos += len(text)
        if not text:
            break
    if pos < TEXT_MINIMUM:
        raise Bad
    # Nothing marks where a text starts, so this may be only part of a file.
    return pos, "txt", False


# (offset, magic bytes, usual extension, check)
SIGNATURES = (
    (0, b"\x89PNG\r\n\x1a\n", "png", check_png),
    (0, b"\xff\xd8\xff", "jpg", check_jpeg),
    (0, b"GIF87a", "gif", check_gif),
    (0, b"GIF89a", "gif", check_gif),
    (0, b"%PDF-", "pdf", check_pdf),
    (0, b"PK\x03\x04", "zip", check_zip),
    (0, b"\x1f\x8b\x08", "gz", check_gzip),
    (0, b"7z\xbc\xaf\x27\x1c", "7z", check_7z),
    (0, b"SQLite format 3\0", "sqlite", check_sqlite),
    (0, b"RIFF", "riff", check_riff),
    (4, b"ftyp", "mp4", check_mp4),
)
STARTS = frozenset(magic[0] for offset, magic, _, _ in SIGNATURES if not offset)


def looks_like_text(block):
    if CONTROL.search(block, 0, 64):
        # Allow a very short file: text, then nothing but zeros.
        if CONTROL.search(block.rstrip(b"\0")):
            return False
    return True


class MapBlocks:
    """Freed ext2/ext3 map blocks: lists of the block numbers of one file."""

    def __init__(self, free, progress=None):
        self.free, fs = free, free.fs
        self.count = fs.block_size // 4
        self.limit = fs.end_block
        self.lists = {}             # map block -> its block numbers
        for block, data in free_blocks(free, progress, "maps"):
            listed = self._parse(data)
            if listed:
                self.lists[block] = listed
        self.doubles = [b for b, listed in self.lists.items()
                        if all(n in self.lists for n in listed)]
        inner = {n for b in self.doubles for n in self.lists[b]}
        self.by_first = {}          # first block number listed -> [map block]
        for block, listed in self.lists.items():
            if block not in inner:
                self.by_first.setdefault(listed[0], []).append(block)

    def _parse(self, data):
        a, b = struct.unpack_from("<II", data)
        low, high = self.free.first, self.limit
        if not low < a < high or not (b == 0 or low < b < high):
            return None
        numbers = struct.unpack(f"<{self.count}I", data)
        used = numbers.index(0) if 0 in numbers else self.count
        numbers, rest = numbers[:used], numbers[used:]
        if any(rest) or max(numbers) >= high or min(numbers) <= low or \
                len(set(numbers)) != used:
            return None
        return numbers

    def layouts(self, start):
        """Possible full block lists of a file that starts at this block.

        The first 12 blocks are not listed anywhere. They are normally in one
        piece, right before the first listed block. If something is in the way
        after n blocks, the other 12 - n are taken to be right before it.
        """
        whole = list(range(start, start + 12))
        for single in self.by_first.get(start + 12, ()):
            for rest in self._listed(single):
                yield whole + rest
        n = 1
        while n < 12 and self._is_data(start + n):
            n += 1
        if n == 12:
            return
        near = sorted(self.by_first, key=lambda first: abs(first - start))
        for first in near[:32]:
            tail = range(first - 12 + n, first)
            if first - 12 + n > 0 and all(map(self._is_data, tail)):
                for single in self.by_first[first]:
                    for rest in self._listed(single):
                        yield whole[:n] + list(tail) + rest

    def _is_data(self, block):
        return self.free.next_free(block) == block and block not in self.lists

    def _listed(self, single):
        listed = list(self.lists[single])
        if len(listed) == self.count:
            after = listed[-1] + 1
            order = sorted(self.doubles, key=lambda b: (
                abs(self.lists[self.lists[b][0]][0] - after), b))
            for double in order[:8]:
                yield listed + [n for child in self.lists[double] for n in self.lists[child]]
        yield listed


def _chunk(free, block):
    """How many blocks to read at once from here: free ones only."""
    most = max(MIB // free.fs.block_size, 1)
    group, index = divmod(block - free.first, free.per_group)
    used = free.group_map(group)
    end = used.find(b"1", index)
    return min((end if end >= 0 else len(used)) - index, most)


def free_blocks(free, progress, stage):
    """Yield (block, contents) for each free block that is not taken."""
    fs, bs = free.fs, free.fs.block_size
    block, limit = free.next_free(free.first), fs.end_block
    start, data = 0, b""
    while block is not None:
        if progress:
            progress(stage, block, limit)
        at = (block - start) * bs
        if not 0 <= at < len(data):
            start, at = block, 0
            try:
                data = fs.read_blocks(block, _chunk(free, block))
            except (OSError, EOFError):
                data = b""
                block = free.next_free(block + 1)
                continue
        yield block, data[at:at + bs]
        block = free.next_free(block + 1)


UNSURE = object()


def identify(free, block, data, maps=None, guess=True):
    """Try to read a file that starts at this block.

    Returns (stream, length, extension, verified) or None. With `guess` off,
    returns UNSURE instead of a result that is not verified.
    """
    checks = []
    if data[0] in STARTS or data[4:8] == b"ftyp":
        checks = [c for offset, magic, _, c in SIGNATURES if data.startswith(magic, offset)]
    if not checks:
        if data[0] < 9 or not looks_like_text(data):
            return None
        checks = [check_text]
    bs = free.fs.block_size
    for blocks in maps.layouts(block) if maps else ():
        for check in checks:
            stream = Stream(free, block, known=blocks)
            try:
                length, ext, _ = check(stream)
            except (Bad, struct.error):
                continue
            if len(blocks) == -(-length // bs):
                # The format ends in the last block of the list.
                return stream, length, ext, check is not check_text
    if not guess and checks == [check_text]:
        return UNSURE
    best = None
    for check in checks:
        for indirect in (True, False) if maps else (False,):
            stream = Stream(free, block, indirect)
            try:
                length, ext, verified = check(stream)
            except (Bad, struct.error):
                continue
            if best is None or (verified, length) > (best[3], best[1]):
                best = stream, length, ext, verified
            if verified:
                return best
    return best if guess or best is None else UNSURE


def follows_format(fs, item):
    """True if a deleted file is whole, judged by its contents and exact size."""
    blocks = [p + i for _, p, c, _ in item.map.runs for i in range(c)]
    stream = Stream(FreeSpace(fs), blocks[0], known=blocks)
    try:
        data = stream.read(0, min(fs.block_size, item.size))
        for offset, magic, _, check in SIGNATURES:
            if data.startswith(magic, offset):
                length, _, verified = check(stream)
                if verified and length == item.size:
                    return True
    except (Bad, struct.error, OSError, EOFError):
        pass
    return False


def carve(fs, taken, progress=None):
    """Yield (stream, length, extension, verified) for files in free space."""
    free = FreeSpace(fs, taken)
    maps = MapBlocks(free, progress) if fs.has_block_lists else None
    unsure = []

    def claim(found):
        for physical, count in found[0].runs(found[1]):
            free.take(physical, count)
        return found

    for block, data in free_blocks(free, progress, "types"):
        try:
            found = identify(free, block, data, maps, guess=False)
        except (OSError, EOFError):
            continue
        if found is UNSURE:
            unsure.append(block)
        elif found:
            yield claim(found)
    # Uncertain ones last, so that they cannot take blocks from certain ones.
    for block in unsure:
        if free.next_free(block) != block:
            continue
        try:
            data = fs.read_blocks(block, 1)
            found = identify(free, block, data, maps)
        except (OSError, EOFError):
            continue
        if found:
            yield claim(found)


def save_carved(fs, taken, dest, progress=None):
    """Save what `carve` finds under by type/. Returns report rows."""
    rows, counts = [], {}
    for stream, length, ext, verified in carve(fs, taken, progress):
        counts[ext] = n = counts.get(ext, 0) + 1
        target = dest.place([b"by type", ext.encode(), b"%s_%05d.%s" % (
            ext.encode(), n, ext.encode())], b"copy")
        with dest.create(target) as out:
            pos = 0
            while pos < length:
                piece = stream.some(pos)[:length - pos]
                out.write(piece)
                pos += len(piece)
        rows.append({"saved_as": dest.relative(target), "size": length, "verified": verified,
                     "first_block": stream.blocks[0]})
    return rows
