# SPDX-License-Identifier: GPL-2.0-or-later
"""Recognise files by their contents, and find where they end.

Each check follows one format from its first byte and returns
(length, extension, verified), or raises Bad. "Verified" means that checksums
or a strict end mark showed that the file is whole.
"""

import bz2
import codecs
import lzma
import re
import struct
import zlib

CHUNK = 1 << 16
MIB = 1 << 20


class Bad(Exception):
    """The data does not follow the format."""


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


ZIP_PARTS = ((b"word/", "docx"), (b"xl/", "xlsx"), (b"ppt/", "pptx"), (b"visio/", "vsdx"),
             (b"3D/3dmodel", "3mf"), (b"Index/Document.iwa", "pages"),
             (b"AndroidManifest.xml", "apk"), (b"doc.kml", "kmz"), (b"install.rdf", "xpi"),
             (b"META-INF/MANIFEST.MF", "jar"), (b"FixedDocSeq.fdseq", "xps"))
ZIP_TYPES = ((b"opendocument.text", "odt"), (b"opendocument.spreadsheet", "ods"),
             (b"opendocument.presentation", "odp"), (b"opendocument.graphics", "odg"),
             (b"opendocument.formula", "odf"), (b"opendocument.base", "odb"),
             (b"epub+zip", "epub"), (b"image/openraster", "ora"), (b"x-krita", "kra"))


def _zip_kind(names, mimetype):
    for text, ext in ZIP_TYPES:
        if text in mimetype:
            return ext
    for start, ext in ZIP_PARTS:
        if any(n.startswith(start) for n in names):
            return ext
    pictures = [n for n in names if n.lower().endswith((b".jpg", b".jpeg", b".png", b".webp"))]
    if any(n == b"ComicInfo.xml" for n in names) and pictures:
        return "cbz"
    return "whl" if any(n.endswith(b".dist-info/WHEEL") for n in names) else "zip"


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
    ext = {b"WAVE": "wav", b"AVI ": "avi", b"WEBP": "webp",
           b"ACON": "ani", b"RMID": "rmi"}.get(kind)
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
    ext = {b"avif": "avif", b"avis": "avif", b"crx ": "cr3", b"qt  ": "mov", b"M4A ": "m4a",
           b"M4B ": "m4b", b"M4V ": "m4v"}.get(brand, "3gp" if brand[:3] in (b"3gp", b"3g2")
                                               else "mp4")
    return pos, ext if s.read(4, 4) == b"ftyp" else "mov", False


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
    return pos, text_kind(s.read(0, min(pos, 1024))), False


# What a check may raise on data that is not of its format.
FAULTS = (Bad, struct.error, ValueError, IndexError, OverflowError, MemoryError)

# -- helpers for the formats below -------------------------------------------

MIRROR = bytes(int(f"{i:08b}"[::-1], 2) for i in range(256))


class Shifted:
    """A file inside another one, starting at an offset."""

    def __init__(self, stream, offset):
        self.stream, self.offset, self.bs = stream, offset, stream.bs

    def read(self, pos, length):
        return self.stream.read(self.offset + pos, length)

    def some(self, pos):
        return self.stream.some(self.offset + pos)


class Whole:
    """A small file that is in memory."""

    def __init__(self, data):
        self.data, self.bs = data, 4096

    def read(self, pos, length):
        if pos < 0 or pos + length > len(self.data):
            raise Bad
        return self.data[pos:pos + length]

    def some(self, pos):
        if not 0 <= pos < len(self.data):
            raise Bad
        return self.data[pos:pos + CHUNK]


def _number(s, pos, form):
    return struct.unpack(form, s.read(pos, struct.calcsize(form)))[0]


def _ends(s, end, ext, verified=False, least=16, most=1 << 42):
    """The result for a file whose size is known, if that much data is there."""
    if not least <= end <= most:
        raise Bad
    s.read(end - 1, 1)
    return end, ext, verified


def _peek(s, pos, length):
    """Like read, but short or empty at the end of the free space."""
    try:
        return s.read(pos, length)
    except Bad:
        try:
            return s.some(pos)[:length]
        except Bad:
            return b""


def sized(form, at, ext, plus=0, times=1, least=16):
    """A check for formats that give their size at a fixed place."""
    def check(s):
        return _ends(s, _number(s, at, form) * times + plus, ext, least=least)
    return check


# -- sound --------------------------------------------------------------------

MP3_RATES = {(3, 3): (32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448),
             (3, 2): (32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384),
             (3, 1): (32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320),
             (2, 3): (32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256),
             (2, 2): (8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160)}


def _mpeg_audio_frame(head):
    """(size of the frame, what must stay the same) or None."""
    if len(head) < 4 or head[0] != 0xFF or head[1] & 0xE0 != 0xE0:
        return None
    version, layer = head[1] >> 3 & 3, head[1] >> 1 & 3
    rate, hertz, padding = head[2] >> 4, head[2] >> 2 & 3, head[2] >> 1 & 1
    if version == 1 or not layer or rate in (0, 15) or hertz == 3:
        return None
    table = MP3_RATES[(3, layer) if version == 3 else (2, 3 if layer == 3 else 2)]
    bits = table[rate - 1] * 1000
    speed = (44100, 48000, 32000)[hertz] >> {3: 0, 2: 1, 0: 2}[version]
    if layer == 3:
        size = (12 * bits // speed + padding) * 4
    else:
        size = (72 if layer == 1 and version != 3 else 144) * bits // speed + padding
    return size, (version, layer, hertz)


def check_mp3(s):
    pos, tagged = 0, False
    while (head := s.read(pos, 10))[:3] == b"ID3":
        if any(b & 0x80 for b in head[6:]):
            raise Bad
        size = head[6] << 21 | head[7] << 14 | head[8] << 7 | head[9]
        pos += 10 + size + (10 if head[5] & 0x10 else 0)
        tagged = True
    if tagged:
        if s.read(pos, 4) == b"fLaC":
            end, _, verified = check_flac(Shifted(s, pos))
            return pos + end, "flac", verified
        limit = pos + CHUNK             # some programs leave zeros after the tag
        while pos < limit and s.read(pos, 1) == b"\0":
            pos += 1
    frames, kind = 0, None
    while found := _mpeg_audio_frame(_peek(s, pos, 4)):
        size, this = found
        if kind and this != kind:
            break
        kind = this
        s.read(pos + size - 1, 1)
        pos += size
        frames += 1
    if frames < (4 if tagged else 24):
        raise Bad
    if _peek(s, pos, 8) == b"APETAGEX":
        pos += 32 + _number(s, pos + 12, "<I")
    if _peek(s, pos, 3) == b"TAG":
        pos += 128
    return _ends(s, pos, {3: "mp1", 2: "mp2", 1: "mp3"}[kind[1]])


def check_aac(s):
    pos, frames, first = 0, 0, s.read(0, 4)
    while (head := _peek(s, pos, 7))[:2] == first[:2] and len(head) == 7 and \
            head[2] == first[2]:
        size = (head[3] & 3) << 11 | head[4] << 3 | head[5] >> 5
        if size < 8:
            break
        s.read(pos + size - 1, 1)
        pos += size
        frames += 1
    if frames < 16:
        raise Bad
    return pos, "aac", False


AC3_RATES = (32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 448, 512, 576, 640)


def check_ac3(s):
    pos, frames, ext = 0, 0, "ac3"
    while (head := _peek(s, pos, 6))[:2] == b"\x0b\x77" and len(head) == 6:
        if head[5] >> 3 > 10:
            size, ext = ((head[2] & 7) << 8 | head[3]) * 2 + 2, "eac3"
        else:
            hertz, code = head[4] >> 6, head[4] & 63
            if hertz == 3 or code >= 38:
                break
            rate = AC3_RATES[code >> 1]
            size = 2 * (2 * rate if hertz == 0 else 3 * rate if hertz == 2 else
                        320 * rate // 147 + (code & 1))
        s.read(pos + size - 1, 1)
        pos += size
        frames += 1
    if frames < 8:
        raise Bad
    return pos, ext, False


def check_amr(s):
    wide = s.read(0, 9) == b"#!AMR-WB\n"
    sizes = (18, 24, 33, 37, 41, 47, 51, 59, 61, 6) if wide else (13, 14, 16, 18, 20, 21, 27, 32, 6)
    pos = 9 if wide else 6
    if not wide and s.read(5, 1) != b"\n":
        raise Bad
    frames = 0
    while (head := _peek(s, pos, 1)) and head[0] & 0x83 == 0 and head[0] & 4:
        kind = head[0] >> 3
        if kind >= len(sizes) and kind != 15:
            break
        pos += 1 if kind == 15 else sizes[kind]
        frames += 1
    if frames < 4:
        raise Bad
    return _ends(s, pos, "awb" if wide else "amr")


CRC8 = []
CRC16 = []
for _i in range(256):
    _a, _b = _i, _i << 8
    for _ in range(8):
        _a = _a << 1 ^ (0x107 if _a & 0x80 else 0)
        _b = _b << 1 ^ (0x18005 if _b & 0x8000 else 0)
    CRC8.append(_a & 0xFF)
    CRC16.append(_b & 0xFFFF)


def _flac_frame(head, fixed):
    """The number of a FLAC frame (or of its first sample), or None."""
    if len(head) < 6 or head[0] != 0xFF or head[1] != (0xF8 if fixed else 0xF9) or head[3] & 1:
        return None
    size, hertz = head[2] >> 4, head[2] & 15
    if not size or hertz == 15 or head[3] >> 4 > 10:
        return None
    lead, at = head[4], 5
    more = 0
    while more < 7 and lead << more & 0x80:
        more += 1
    if more == 1:
        return None
    number = lead & 0x7F >> more
    for _ in range(max(more - 1, 0)):
        if at >= len(head) or head[at] & 0xC0 != 0x80:
            return None
        number = number << 6 | head[at] & 0x3F
        at += 1
    at += {6: 1, 7: 2}.get(size, 0) + {12: 1, 13: 2, 14: 2}.get(hertz, 0)
    if at >= len(head):
        return None
    crc = 0
    for c in head[:at]:
        crc = CRC8[crc ^ c]
    return number if crc == head[at] else None


def check_flac(s):
    info, pos, last = s.read(8, 34), 4, False
    if s.read(4, 1)[0] & 0x7F or _number(s, 4, ">I") & 0xFFFFFF != 34:
        raise Bad
    while not last:
        head, = struct.unpack(">I", s.read(pos, 4))
        last = bool(head >> 31)
        if head >> 24 & 0x7F > 6 and head >> 24 & 0x7F != 127:
            raise Bad
        pos += 4 + (head & 0xFFFFFF)
    low, high = struct.unpack_from(">HH", info)
    least = int.from_bytes(info[4:7], "big")
    most = int.from_bytes(info[7:10], "big") or MIB
    total = (info[13] & 15) << 32 | int.from_bytes(info[14:18], "big")
    fixed = s.read(pos + 1, 1) == b"\xf8"
    if fixed and not high:
        raise Bad
    want = _flac_frame(s.read(pos, 16), fixed)
    if want != 0:
        raise Bad
    # Frames do not give their size, so the start of each next one is looked for.
    mark = b"\xff\xf8" if fixed else b"\xff\xf9"
    goal = -(-total // high) - 1 if fixed else None
    number = 0
    while goal is None or number < goal:
        data = _peek(s, pos, most + 16)
        at, found = data.find(mark, max(least, 2)), None
        while at >= 0:
            found = _flac_frame(data[at:at + 16], fixed)
            if found is not None and (found == number + 1 if fixed else found > number):
                break
            at, found = data.find(mark, at + 1), None
        if found is None:
            if goal is not None and total:
                raise Bad
            break
        pos, number = pos + at, found
    # The last frame ends where its checksum comes out right.
    data, crc = _peek(s, pos, most + 2), 0
    for i, c in enumerate(data):
        crc = (crc << 8 & 0xFFFF) ^ CRC16[crc >> 8 ^ c]
        end = pos + i + 1
        if crc == 0 and i >= max(least - 1, 8) and not any(_peek(s, end, -end % s.bs)):
            return end, "flac", True
    raise Bad


def check_ogg(s):
    pos, open_parts, ext, first = 0, set(), None, b""
    while (head := _peek(s, pos, 27))[:5] == b"OggS\0" and len(head) == 27:
        flags, serial, crc, count = head[5], head[14:18], head[22:26], head[26]
        table = s.read(pos + 27, count)
        size = 27 + count + sum(table)
        page = s.read(pos, size)
        # The usual CRC-32 with its bits the other way around.
        data = page[:22] + bytes(4) + page[26:]
        found = ~zlib.crc32(data.translate(MIRROR), 0xFFFFFFFF) & 0xFFFFFFFF
        if int(f"{found:032b}"[::-1], 2) != struct.unpack("<I", crc)[0]:
            break
        if flags & 2:
            open_parts.add(serial)
            first += page[27 + count:27 + count + 16]
        if flags & 4:
            open_parts.discard(serial)
        pos += size
        if not open_parts:
            break
    if not pos:
        raise Bad
    for mark, kind in ((b"theora", "ogv"), (b"OpusHead", "opus"), (b"Speex", "spx"),
                       (b"\x7fFLAC", "oga")):
        if mark in first:
            ext = ext or kind
    return pos, ext or "ogg", not open_parts


def check_form(s):
    size, kind = struct.unpack(">I4s", s.read(4, 8))
    ext = {b"AIFF": "aiff", b"AIFC": "aifc", b"ILBM": "iff", b"PBM ": "iff", b"8SVX": "8svx"}
    if kind not in ext:
        raise Bad
    pos = 12
    while pos < 8 + size:
        name, length = struct.unpack(">4sI", s.read(pos, 8))
        if not all(32 <= c < 127 for c in name):
            raise Bad
        pos += 8 + length + length % 2
    if pos not in (8 + size, 9 + size):
        raise Bad
    return _ends(s, 8 + size, ext[kind])


def check_midi(s):
    size, _, tracks = struct.unpack(">IHH", s.read(4, 8))
    if size != 6 or not tracks:
        raise Bad
    pos = 14
    for _ in range(tracks):
        kind, length = struct.unpack(">4sI", s.read(pos, 8))
        if kind != b"MTrk" or s.read(pos + 8 + length - 3, 3) != b"\xff\x2f\0":
            raise Bad
        pos += 8 + length
    return pos, "mid", True


def check_au(s):
    start, size, kind, hertz, channels = struct.unpack(">5I", s.read(4, 20))
    if not 24 <= start < CHUNK or size == 0xFFFFFFFF or not 1 <= kind <= 27 or not hertz \
            or not 1 <= channels <= 16:
        raise Bad
    return _ends(s, start + size, "au")


def check_wavpack(s):
    pos = 0
    while (head := _peek(s, pos, 32))[:4] == b"wvpk" and len(head) == 32:
        size, version = struct.unpack_from("<IH", head, 4)
        if not 24 <= size < 16 * MIB or not 0x402 <= version <= 0x410:
            break
        pos += 8 + size
        s.read(pos - 1, 1)
    if _peek(s, pos, 8) == b"APETAGEX":
        pos += 32 + _number(s, pos + 12, "<I")
    return _ends(s, pos, "wv")


def check_ape(s):
    version, a, b, c, d, low, high, tail = struct.unpack("<H2x7I", s.read(4, 32))
    if not 3980 <= version < 5000 or not 52 <= a < 4096 or b != 24:
        raise Bad
    pos = a + b + c + d + (high << 32 | low) + tail
    if _peek(s, pos, 8) == b"APETAGEX":
        pos += 32 + _number(s, pos + 12, "<I")
    return _ends(s, pos, "ape")


def check_caf(s):
    pos, seen = 8, set()
    while re.fullmatch(rb"[a-z]{4}", (head := _peek(s, pos, 12))[:4]) and len(head) == 12:
        size, = struct.unpack_from(">q", head, 4)
        if size < 0:
            raise Bad
        seen.add(head[:4])
        pos += 12 + size
    if not {b"desc", b"data"} <= seen:
        raise Bad
    return _ends(s, pos, "caf")


# -- video --------------------------------------------------------------------

def _element(s, pos, strip):
    """(value, bytes used) of a variable-length number of Matroska."""
    first = s.read(pos, 1)[0]
    if not first:
        raise Bad
    length = 9 - first.bit_length()
    value = int.from_bytes(s.read(pos, length), "big")
    if strip:
        mask = (1 << 7 * length) - 1
        value &= mask
        if value == mask:
            value = None                # not known when it was written
    return value, length


SEGMENT = 0x18538067
IN_SEGMENT = frozenset((0x114D9B74, 0x1549A966, 0x1654AE6B, 0x1F43B675, 0x1C53BB6B, 0x1941A469,
                        0x1043A770, 0x1254C367, 0xEC, 0xBF))
IN_CLUSTER = frozenset((0xE7, 0x5854, 0xA7, 0xAB, 0xA3, 0xA0, 0xAF, 0xEC, 0xBF))


def check_matroska(s):
    size, used = _element(s, 4, True)
    if size is None or size > 4096:
        raise Bad
    head = s.read(4 + used, size)
    pos = 4 + used + size
    kind, a = _element(s, pos, False)
    if kind != SEGMENT:
        raise Bad
    size, b = _element(s, pos + a, True)
    pos += a + b
    end = None if size is None else pos + size
    seen = 0
    while end is None or pos < end:
        try:
            kind, a = _element(s, pos, False)
            if kind not in IN_SEGMENT and not (end is None and kind in IN_CLUSTER):
                if end is None:
                    break
                raise Bad
            size, b = _element(s, pos + a, True)
            if size is None and kind != 0x1F43B675:
                raise Bad
            s.read(pos + a + b + (size or 0) - 1, 1)
        except Bad:
            if end is None and seen:
                break
            raise
        pos += a + b + (size or 0)
        seen += 1
        if size is None:
            end = None
    if not seen or end is not None and pos != end:
        raise Bad
    return pos, "webm" if b"webm" in head else "mkv", False


def check_flv(s):
    pos, tags = _number(s, 5, ">I"), 0
    if pos != 9:
        raise Bad
    pos += 4
    while (head := _peek(s, pos, 11))[:1] in (b"\x08", b"\x09", b"\x12") and len(head) == 11:
        size = int.from_bytes(head[1:4], "big") + 11
        if head[8:11] != bytes(3) or _number(s, pos + size, ">I") != size:
            break
        pos += size + 4
        tags += 1
    if tags < 2:
        raise Bad
    return pos, "flv", False


ASF_PARTS = tuple(bytes.fromhex(x) for x in (
    "3626b2758e66cf11a6d900aa0062ce6c", "90080033b1e5cf1189f400a0c90349cb",
    "d329e2d6da35d111903400a0c90349be", "f803b1fead12644c840f2a1d2f7ad48c",
    "d03fb73c4a0c034895 3dedf7b6228f0c".replace(" ", "")))
ASF_VIDEO = bytes.fromhex("c0ef19bc4d5bcf11a8fd00805f5c442b")


def check_asf(s):
    size = _number(s, 16, "<Q")
    if not 30 <= size < 16 * MIB:
        raise Bad
    ext, pos = "wmv" if ASF_VIDEO in s.read(0, size) else "wma", size
    while (head := _peek(s, pos, 24))[:16] in ASF_PARTS and len(head) == 24:
        size, = struct.unpack_from("<Q", head, 16)
        if size < 24:
            raise Bad
        pos += size
        s.read(pos - 1, 1)
    if pos == size:
        raise Bad
    return _ends(s, pos, ext)


def check_mpeg(s):
    pos, packs = 0, 0
    while (head := _peek(s, pos, 6))[:3] == b"\0\0\1" and len(head) == 6:
        kind = head[3]
        if kind == 0xB9:
            return _ends(s, pos + 4, "mpg")
        if kind == 0xBA:
            packs += 1
            pos += 14 + (s.read(pos + 13, 1)[0] & 7) if head[4] & 0xC0 == 0x40 else 12
        elif kind >= 0xBB:
            pos += 6 + (head[4] << 8 | head[5])
        else:
            break
    if packs < 4:
        raise Bad
    return _ends(s, pos, "mpg")


def _packets(s, step, first):
    pos, count = 0, 0
    while True:
        data = _peek(s, pos, step * 512)
        marks = data[first::step]
        good = len(marks) - len(marks.lstrip(b"G"))
        whole = min(good, len(data) // step)
        pos += whole * step
        count += whole
        if whole < 512 and (whole < len(data) // step or not whole):
            break
    if count < 32:
        raise Bad
    return pos


def check_ts(s):
    return _packets(s, 188, 0), "ts", False


def check_m2ts(s):
    return _packets(s, 192, 4), "m2ts", False


def check_realmedia(s):
    pos, seen = 0, set()
    while (head := _peek(s, pos, 8))[:4] in (b".RMF", b"PROP", b"MDPR", b"CONT", b"DATA",
                                             b"INDX", b"RMMD") and len(head) == 8:
        size, = struct.unpack_from(">I", head, 4)
        if size < 10:
            break
        seen.add(head[:4])
        pos += size
        s.read(pos - 1, 1)
    if b"DATA" not in seen:
        raise Bad
    return pos, "rm", False


def check_swf(s):
    size = _number(s, 4, "<I")
    if not 1 <= s.read(3, 1)[0] <= 50 or not 20 < size < 512 * MIB:
        raise Bad
    if s.read(0, 1) == b"F":
        return _ends(s, size, "swf")
    end, _, found = _inflate(s, 8, 15)
    if found + 8 != size:
        raise Bad
    return end, "swf", True


# -- pictures -----------------------------------------------------------------

def check_bmp(s):
    size, zero, start, head, width, height, planes, depth, packing = struct.unpack(
        "<IIIIiiHHI", s.read(2, 32))
    if zero or head not in (40, 52, 56, 64, 108, 124) or planes != 1 or \
            depth not in (1, 4, 8, 16, 24, 32) or not 0 < width < 1 << 17 or \
            not 0 < abs(height) < 1 << 17 or start < 14 + head or packing > 6:
        raise Bad
    if packing in (0, 3, 6):
        need = start + (width * depth + 31) // 32 * 4 * abs(height)
        if not need <= size <= need + 4096:
            raise Bad
    return _ends(s, size, "bmp")


def check_icon(s):
    kind, count = struct.unpack("<HH", s.read(2, 4))
    if not 1 <= count <= 64:
        raise Bad
    end = start = 6 + 16 * count
    for i in range(count):
        zero, size, at = struct.unpack("<3xB4xII", s.read(6 + 16 * i, 16))
        if zero or at < start or not 40 <= size < 16 * MIB or \
                s.read(at, 4) not in (b"\x89PNG", b"\x28\0\0\0"):
            raise Bad
        end = max(end, at + size)
    return _ends(s, end, "ico" if kind == 1 else "cur")


TIFF_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8, 13: 4}
RAW_MAKERS = ((b"NIKON", "nef"), (b"SONY", "arw"), (b"PENTAX", "pef"), (b"SAMSUNG", "srw"),
              (b"HASSELBLAD", "3fr"), (b"EASTMAN KODAK", "dcr"), (b"KODAK", "dcr"))


def check_tiff(s):
    """TIFF, and the raw photos of most cameras, which are built like it."""
    head = s.read(0, 12)
    order = "<" if head[:2] == b"II" else ">"
    queue, seen, end = [struct.unpack_from(order + "I", head, 4)[0]], set(), 8
    maker, ext, pictures, inner = b"", None, 0, False
    if head[8:10] == b"CR":
        ext = "cr2"
    elif head[2:4] in (b"RO", b"RS", b"OR", b"SR"):
        ext = "orf"
    elif head[2:4] == b"U\0":
        ext = "rw2"
    while queue:
        at = queue.pop()
        if at in seen or not at:
            continue
        if len(seen) > 4096 or at < 8:
            raise Bad
        seen.add(at)
        count, = struct.unpack(order + "H", s.read(at, 2))
        if not 1 <= count <= 1024:
            raise Bad
        table = s.read(at + 2, 12 * count + 4)
        end = max(end, at + 6 + 12 * count)
        lists = {}
        for i in range(count):
            tag, kind, n = struct.unpack_from(order + "HHI", table, 12 * i)
            size = TIFF_SIZES.get(kind, 0) * n
            if not size:
                continue
            where = 12 * i + 8
            if size > 4:
                place, = struct.unpack_from(order + "I", table, where)
                end = max(end, place + size)
                if size > 16 * MIB:
                    continue
            if tag in (273, 279, 324, 325, 513, 514, 330, 34665, 34853, 271, 50706):
                data = s.read(place, size) if size > 4 else table[where:where + size]
                if tag == 271:
                    maker = data.upper()
                elif tag == 50706:
                    ext = "dng"
                elif kind in (3, 4, 13):
                    lists[tag] = struct.unpack(f"{order}{n}{'H' if kind == 3 else 'I'}", data)
        for starts, sizes in ((273, 279), (324, 325), (513, 514)):
            for a, b in zip(lists.get(starts, ()), lists.get(sizes, ())):
                end = max(end, a + b)
                pictures += 1
        for tag in (330, 34665, 34853):
            queue.extend(lists.get(tag, ()))
            inner |= tag == 330
        following, = struct.unpack_from(order + "I", table, 12 * count)
        if ext != "rw2":
            queue.append(following)
    if not pictures:
        raise Bad
    if not ext and inner:
        ext = next((e for m, e in RAW_MAKERS if maker.startswith(m)), None)
    return _ends(s, end, ext or "tif", most=1 << 32)


def check_raf(s):
    numbers = struct.unpack(">6I", s.read(84, 24))
    return _ends(s, max(a + b for a, b in zip(numbers[::2], numbers[1::2])), "raf",
                 least=4096)


def check_psd(s):
    version, zero, channels, height, width, depth, mode = struct.unpack(
        ">H6sHIIHH", s.read(4, 22))
    if version not in (1, 2) or any(zero) or not 1 <= channels <= 56 or \
            depth not in (1, 8, 16, 32) or not width or not height or mode > 9:
        raise Bad
    pos = 26
    for wide in (False, False, version == 2):
        pos += (8 if wide else 4) + _number(s, pos, ">Q" if wide else ">I")
    packing = _number(s, pos, ">H")
    pos += 2
    if packing == 0:
        pos += (width * depth + 7) // 8 * height * channels
    elif packing == 1:
        form, n = ("I", 4) if version == 2 else ("H", 2)
        rows = height * channels
        pos += rows * n + sum(struct.unpack(f">{rows}{form}", s.read(pos, rows * n)))
    else:
        raise Bad
    return _ends(s, pos, "psb" if version == 2 else "psd")


PICTURE_BOXES = frozenset((b"jP  ", b"ftyp", b"jp2h", b"jp2c", b"uuid", b"xml ", b"uinf", b"jp2i",
                           b"res ", b"JXL ", b"jxlc", b"jxlp", b"jxll", b"jxli", b"Exif", b"brob",
                           b"jbrd", b"jumb", b"rreq", b"asoc"))


def check_boxes(s):
    pos, seen = 0, set()
    while (head := _peek(s, pos, 8))[4:] in PICTURE_BOXES and len(head) == 8:
        size, = struct.unpack_from(">I", head)
        if size == 1:
            size = _number(s, pos + 8, ">Q")
        if head[4:] == b"jp2c" and size == 0:       # up to the end of the file
            pos = _codestream(s, pos + 8)
            seen.add(b"jp2c")
            break
        if size < 8:
            raise Bad
        seen.add(head[4:])
        pos += size
    if not seen & {b"jp2c", b"jxlc", b"jxlp"}:
        raise Bad
    return _ends(s, pos, "jp2" if b"jp2c" in seen else "jxl")


def _codestream(s, pos):
    """Follow a JPEG 2000 picture to its end."""
    if s.read(pos, 4) != b"\xff\x4f\xff\x51":
        raise Bad
    pos += 2
    while True:
        mark, size = struct.unpack(">HH", s.read(pos, 4))
        if mark == 0xFFD9:
            return pos + 2
        if mark == 0xFF90:
            length = _number(s, pos + 6, ">I")
            if not length:
                raise Bad
            pos += length
        elif 0xFF50 <= mark <= 0xFF65 and size >= 2:
            pos += 2 + size
        else:
            raise Bad


def check_j2k(s):
    return _codestream(s, 0), "j2k", True


def check_exr(s):
    if s.read(4, 1) != b"\2" or s.read(5, 1)[0] & 0x1A:
        raise Bad                       # in tiles or several parts
    pos, values = 8, {}
    while s.read(pos, 1) != b"\0":
        name, _, rest = s.read(pos, 64).partition(b"\0")
        kind = rest.partition(b"\0")[0]
        pos += len(name) + len(kind) + 2
        size = _number(s, pos, "<I")
        if size > MIB:
            raise Bad
        values[name] = s.read(pos + 4, size)
        pos += 4 + size
    try:
        _, top, _, bottom = struct.unpack("<4i", values[b"dataWindow"])
        rows = {0: 1, 1: 1, 2: 1, 3: 16, 4: 32, 5: 16, 6: 32, 7: 32, 8: 32, 9: 256}[
            values[b"compression"][0]]
    except (KeyError, IndexError):
        raise Bad from None
    count = -(-(bottom - top + 1) // rows)
    if not 0 < count < 1 << 17:
        raise Bad
    last = max(struct.unpack(f"<{count}Q", s.read(pos + 1, 8 * count)))
    return _ends(s, last + 8 + _number(s, last + 4, "<I"), "exr")


def check_wmf(s):
    if _number(s, 22, "<H") not in (1, 2) or _number(s, 24, "<H") != 9:
        raise Bad
    return _ends(s, 22 + 2 * _number(s, 28, "<I"), "wmf")


def check_emf(s):
    if _number(s, 0, "<I") != 1:
        raise Bad
    return _ends(s, _number(s, 48, "<I"), "emf", least=88, most=1 << 31)


def check_djvu(s):
    if s.read(12, 4) not in (b"DJVU", b"DJVM"):
        raise Bad
    return _ends(s, 12 + _number(s, 8, ">I"), "djvu")


# -- archives -----------------------------------------------------------------

def _unpacked(s, make, ext, error):
    """Follow a file to its end by unpacking it, which checks all of it."""
    engine, pos, size = make(), 0, 0
    while not engine.eof:
        data = s.some(pos)
        pos += len(data)
        try:
            out = engine.decompress(data, MIB)
            size += len(out)
            while not engine.eof and not engine.needs_input:
                out = engine.decompress(b"", MIB)
                size += len(out)
        except error:
            raise Bad from None
        if size > 4096 * MIB:
            raise Bad
    end = pos - len(engine.unused_data)
    return end, ext, True


def check_bz2(s):
    return _unpacked(s, bz2.BZ2Decompressor, "bz2", (OSError, ValueError))


def check_xz(s):
    return _unpacked(s, lambda: lzma.LZMADecompressor(lzma.FORMAT_XZ, 1 << 30), "xz",
                     lzma.LZMAError)


def check_zstd(s):
    pos = 0
    while _peek(s, pos, 4) == b"\x28\xb5\x2f\xfd":
        flags = s.read(pos + 4, 1)[0]
        if flags & 8:
            raise Bad
        alone = flags >> 5 & 1
        pos += 5 + (not alone) + (0, 1, 2, 4)[flags & 3] + (alone, 2, 4, 8)[flags >> 6]
        while True:
            head = int.from_bytes(s.read(pos, 3), "little")
            kind, size = head >> 1 & 3, head >> 3
            if kind == 3 or size > 1 << 17:
                raise Bad
            pos += 3 + (1 if kind == 1 else size)
            if head & 1:
                break
        pos += 4 if flags & 4 else 0
    return _ends(s, pos, "zst", least=9)


def check_lz4(s):
    flags = s.read(4, 1)[0]
    if flags >> 6 != 1 or flags & 2:
        raise Bad
    pos = 7 + (8 if flags & 8 else 0) + (4 if flags & 1 else 0)
    while size := _number(s, pos, "<I") & 0x7FFFFFFF:
        if size > 4 * MIB:
            raise Bad
        pos += 4 + size + (4 if flags & 16 else 0)
    return _ends(s, pos + 4 + (4 if flags & 4 else 0), "lz4")


def check_tar(s):
    pos, files = 0, 0
    while any(head := s.read(pos, 512)):
        try:
            total = int(head[148:156].strip(b" \0") or b"0", 8)
            size = int.from_bytes(head[125:136], "big") if head[124] & 0x80 else \
                int(head[124:136].strip(b" \0") or b"0", 8)
        except ValueError:
            raise Bad from None
        if total != sum(head) - sum(head[148:156]) + 8 * 32:
            raise Bad
        pos += 512 + (-(-size // 512) * 512 if head[156:157] not in b"123456" or
                      head[156:157] == b"\0" else 0)
        files += 1
    if not files or any(s.read(pos + 512, 512)):
        raise Bad
    pos += 1024
    # Most programs fill the last 10,240 bytes with zeros.
    full = -(-pos // 10240) * 10240
    rest = _peek(s, pos, full - pos)
    if len(rest) == full - pos and not any(rest):
        pos = full
    return pos, "tar", True


def check_rar(s):
    pos, files = 7, 0
    if s.read(6, 1) == b"\1":
        return _check_rar5(s)
    while True:
        crc, kind, flags, size = struct.unpack("<HBHH", s.read(pos, 7))
        if not 0x72 <= kind <= 0x7B or not 7 <= size:
            raise Bad
        head = s.read(pos, size)
        if kind != 0x7B or size > 7:
            covered = head[2:] if kind != 0x74 or not flags & 0x200 else None
            if covered and zlib.crc32(covered) & 0xFFFF != crc:
                raise Bad
        if kind == 0x73 and flags & 0x80:
            raise Bad                   # even the list of files is encrypted
        pos += size
        if flags & 0x8000 or kind in (0x74, 0x7A):
            pos += struct.unpack_from("<I", head, 7)[0]
            if kind in (0x74, 0x7A) and flags & 0x100:
                pos += struct.unpack_from("<I", head, 32)[0] << 32
        files += kind == 0x74
        if kind == 0x7B:
            return _ends(s, pos, "rar", bool(files))


def _check_rar5(s):
    def number(data, at):
        value = shift = 0
        while True:
            if at >= len(data) or shift > 63:
                raise Bad
            value |= (data[at] & 0x7F) << shift
            shift += 7
            at += 1
            if not data[at - 1] & 0x80:
                return value, at

    pos = 8
    while True:
        start = s.read(pos, 7)
        size, at = number(start, 4)
        if not 2 <= size <= 2 * MIB:
            raise Bad
        head = s.read(pos + 4, at - 4 + size)
        if zlib.crc32(head) != struct.unpack_from("<I", start)[0]:
            raise Bad
        at -= 4
        kind, at = number(head, at)
        flags, at = number(head, at)
        if flags & 1:
            _, at = number(head, at)
        data = number(head, at)[0] if flags & 2 else 0
        pos += 4 + len(head) + data
        if kind == 5:
            return _ends(s, pos, "rar", True)
        if not 1 <= kind <= 3:
            raise Bad


def check_ar(s):
    pos, first = 8, None
    while (head := _peek(s, pos, 60))[58:] == b"`\n":
        try:
            size = int(head[48:58])
        except ValueError:
            raise Bad from None
        first = first or head[:16]
        pos += 60 + size
        s.read(pos - 1, 1)
        if size % 2 and _peek(s, pos, 1) == b"\n":
            pos += 1
    if not first:
        raise Bad
    return pos, "deb" if first.startswith(b"debian-binary") else "a", False


def check_rpm(s):
    if s.read(96, 4) != b"\x8e\xad\xe8\1":
        raise Bad
    count, size = struct.unpack(">II", s.read(104, 8))
    if count > 1024 or size > 16 * MIB:
        raise Bad
    values = 112 + 16 * count
    start = values + -(-size // 8) * 8
    for i in range(count):
        tag, kind, at, _ = struct.unpack(">4I", s.read(112 + 16 * i, 16))
        if (tag, kind) in ((1000, 4), (270, 5)):
            return _ends(s, start + _number(s, values + at, ">I" if kind == 4 else ">Q"), "rpm")
    raise Bad


def check_cpio(s):
    pos = 0
    while True:
        head = s.read(pos, 110)
        if head[:6] not in (b"070701", b"070702"):
            raise Bad
        try:
            size, name = int(head[54:62], 16), int(head[94:102], 16)
        except ValueError:
            raise Bad from None
        last = s.read(pos + 110, min(name, 11)) == b"TRAILER!!!\0"
        pos = -(-(pos + 110 + name) // 4) * 4
        pos = -(-(pos + size) // 4) * 4
        if last:
            full = -(-pos // 512) * 512
            rest = _peek(s, pos, full - pos)
            return _ends(s, full if len(rest) == full - pos and not any(rest) else pos, "cpio")


def check_squashfs(s):
    end, ext, _ = _ends(s, _number(s, 40, "<Q"), "squashfs", least=96)
    rest = _peek(s, end, -end % 4096)
    return end + len(rest) if len(rest) == -end % 4096 and not any(rest) else end, ext, False


def check_crx(s):
    version, size = struct.unpack("<II", s.read(4, 8))
    start = 12 + size
    if version == 2:
        start = 16 + size + _number(s, 12, "<I")
    end, _, verified = check_zip(Shifted(s, start))
    return start + end, "crx", verified


# -- documents ----------------------------------------------------------------

OLE_NAMES = (("WordDocument", "doc"), ("Workbook", "xls"), ("Book", "xls"),
             ("PowerPoint Document", "ppt"), ("VisioDocument", "vsd"),
             ("__properties_version1.0", "msg"), ("Quill", "pub"))
INSTALLER = bytes.fromhex("84100c0000000000c000000000000046")
FREE, LAST_SECTOR = 0xFFFFFFFF, 0xFFFFFFFA


def check_ole(s):
    """Old Word, Excel and PowerPoint, Outlook messages and Windows installers."""
    head = s.read(0, 512)
    shift, = struct.unpack_from("<H", head, 30)
    count, folder, more = (struct.unpack_from("<I", head, at)[0] for at in (44, 48, 68))
    if shift not in (9, 12) or not 1 <= count <= 1 << 16:
        raise Bad
    size = 1 << shift
    tables = list(struct.unpack_from("<109I", head, 76))
    while more < LAST_SECTOR and len(tables) < count + 128:
        part = struct.unpack(f"<{size // 4}I", s.read((more + 1) << shift, size))
        tables += part[:-1]
        more = part[-1]
    used = []
    for table in tables[:count]:
        if table >= LAST_SECTOR:
            raise Bad
        used += struct.unpack(f"<{size // 4}I", s.read((table + 1) << shift, size))
    last = max((i for i, v in enumerate(used) if v != FREE), default=0)
    ext, names, seen = None, set(), set()
    while folder < LAST_SECTOR and folder not in seen and len(seen) < 4096:
        seen.add(folder)
        data = s.read((folder + 1) << shift, size)
        for at in range(0, size, 128):
            length, = struct.unpack_from("<H", data, at + 64)
            if 2 <= length <= 64:
                names.add(data[at:at + length - 2].decode("utf-16-le", "replace"))
            if data[at + 66] == 5 and data[at + 80:at + 96] == INSTALLER:
                ext = "msi"
        folder = used[folder] if folder < len(used) else FREE
    if "Root Entry" not in names and "R" not in names:
        raise Bad
    ext = ext or next((e for name, e in OLE_NAMES if name in names), "ole")
    return _ends(s, (last + 2) << shift, ext)


def _after_text(s, end):
    """Include line ends after the last mark of a text format."""
    return end + len(re.match(rb"[\r\n \x1a]*", _peek(s, end, 16))[0])


def check_rtf(s):
    depth, pos, tail = 0, 0, b""
    while pos < 256 * MIB:
        text = tail + s.some(pos)
        base = pos - len(tail)
        pos = base + len(text)
        tail = b""
        for m in re.finditer(rb"(?s)\\(.?)|[{}]|[\0-\x08\x0e-\x1f]", text):
            if m[0] == b"\\":
                tail = b"\\"
            elif m[0] == b"{":
                depth += 1
            elif m[0] == b"}":
                depth -= 1
                if not depth:
                    return _ends(s, _after_text(s, base + m.end()), "rtf", True, least=64)
            elif len(m[0]) == 1:
                raise Bad
    raise Bad


def check_postscript(s):
    pos, tail = 0, b""
    ext = "eps" if b"EPSF" in s.read(0, 32) else "ps"
    while pos < 256 * MIB:
        text = tail + s.some(pos)
        base = pos - len(tail)
        for m in re.finditer(rb"%%EOF", text):
            end = _after_text(s, base + m.end())
            if not any(_peek(s, end, -end % s.bs)):
                return end, ext, True
        pos = base + len(text)
        tail = text[-8:]
    raise Bad


def check_palm(s):
    count = _number(s, 76, ">H")
    if not 1 <= count or s.read(60, 8) not in (b"BOOKMOBI", b"TEXtREAd"):
        raise Bad
    places = [_number(s, 78 + 8 * i, ">I") for i in range(count)]
    if places != sorted(places) or places[0] < 78 + 8 * count or \
            s.read(places[-1], 4) != b"\xe9\x8e\r\n":
        raise Bad
    return places[-1] + 4, "mobi" if s.read(60, 4) == b"BOOK" else "prc", True


def check_chm(s):
    at = _number(s, 56, "<Q")
    if at > CHUNK or _number(s, at, "<I") != 0x1FE:
        raise Bad
    return _ends(s, _number(s, at + 8, "<Q"), "chm")


def check_outlook(s):
    version = _number(s, 10, "<H")
    if s.read(8, 2) not in (b"SM", b"SO"):
        raise Bad
    ext = "pst" if s.read(8, 2) == b"SM" else "ost"
    if version >= 23:
        return _ends(s, _number(s, 184, "<Q"), ext, least=1024)
    return _ends(s, _number(s, 168, "<I"), ext, least=1024)


def check_torrent(s):
    pos, depth, keys = 0, 0, 0
    while pos < 64 * MIB:
        c = s.read(pos, 1)
        if c in b"dl":
            depth += 1
            pos += 1
        elif c == b"e":
            depth -= 1
            pos += 1
            if not depth:
                if not keys:
                    raise Bad
                return pos, "torrent", True
        elif m := re.match(rb"i-?\d{1,20}e", _peek(s, pos, 24)):
            pos += m.end()
        elif m := re.match(rb"(\d{1,9}):", _peek(s, pos, 12)):
            keys += s.read(pos + m.end(), min(int(m[1]), 6)) == b"pieces"
            pos += m.end() + int(m[1])
        else:
            raise Bad
    raise Bad


def check_wide_text(s):
    """Text in UTF-16, as Windows Notepad can save it."""
    order = "utf-16-le" if s.read(0, 2) == b"\xff\xfe" else "utf-16-be"
    pos, text = 2, ""
    while pos < 64 * MIB:
        data = _peek(s, pos, s.bs - pos % s.bs)
        data = data[:len(data) // 2 * 2]
        if not data:
            break
        try:
            part = data.decode(order)
        except UnicodeDecodeError:
            raise Bad from None
        whole, end, _ = part.partition("\0")
        text += whole
        pos += len(whole.encode(order))
        if end:
            break
    letters = sum(c.isalnum() or c.isspace() or c in ".,;:-_/()\"'<>=[]{}" for c in text)
    if len(text) < TEXT_MINIMUM // 2 or letters < len(text) * 0.9 or \
            sum(ord(c) < 0x530 for c in text) < len(text) * 0.8:
        raise Bad
    return pos, "txt", False


# -- programs, fonts and data -------------------------------------------------

def check_elf(s):
    head = s.read(0, 64)
    if head[4] not in (1, 2) or head[5] not in (1, 2) or head[6] != 1:
        raise Bad
    order, wide = "<" if head[5] == 1 else ">", head[4] == 2
    kind, = struct.unpack_from(order + "H", head, 16)
    parts, sections = struct.unpack_from(order + ("QQ" if wide else "II"), head,
                                         32 if wide else 28)
    a, b, c, d = struct.unpack_from(order + "4H", head, 54 if wide else 42)
    end = 64 if wide else 52
    for i in range(b if parts else 0):
        form = "I4xQ16xQ" if wide else "II8xI"
        _, at, size = struct.unpack(order + form, s.read(parts + a * i, struct.calcsize(
            order + form)))
        end = max(end, at + size)
    if sections and d:
        for i in range(d):
            form = "4xI16xQQ" if wide else "4xI8xII"
            what, at, size = struct.unpack(order + form, s.read(sections + c * i, struct.calcsize(
                order + form)))
            if what != 8:               # takes no room in the file
                end = max(end, at + size)
        end = max(end, sections + c * d)
    return _ends(s, end, {1: "o", 4: "core"}.get(kind, "elf"), least=53, most=1 << 36)


def check_windows_program(s):
    at = _number(s, 60, "<I")
    if not 64 <= at < CHUNK or s.read(at, 4) != b"PE\0\0":
        raise Bad
    count, extra, flags = struct.unpack("<H12xHH", s.read(at + 6, 18))
    if not 1 <= count <= 96:
        raise Bad
    table, end = at + 24 + extra, 0
    for i in range(count):
        size, where = struct.unpack("<II", s.read(table + 40 * i + 16, 8))
        end = max(end, size + where if where else 0)
    wide = _number(s, at + 24, "<H") == 0x20B
    signed = at + 24 + (144 if wide else 128)
    symbols, number = struct.unpack("<II", s.read(at + 12, 8))
    if symbols >= end and number:       # left in by some compilers
        end = symbols + 18 * number
        end += _number(s, end, "<I")
        rest = _peek(s, end, -end % 512)
        end += len(rest) if not any(rest) else 0
    if signed + 8 <= table:
        where, size = struct.unpack("<II", s.read(signed, 8))
        if where >= end and size < 16 * MIB:
            end = where + size
    return _ends(s, end, "dll" if flags & 0x2000 else "exe", least=512, most=1 << 32)


def check_wasm(s):
    pos, last = 8, 0
    while (kind := _peek(s, pos, 1)) and kind[0] <= 13:
        size = shift = used = 0
        while True:
            c = s.read(pos + 1 + used, 1)[0]
            size |= (c & 0x7F) << shift
            shift += 7
            used += 1
            if not c & 0x80 or used > 5:
                break
        if not size:
            break
        last += 1
        pos += 1 + used + size
    if last < 2:
        raise Bad
    return _ends(s, pos, "wasm")


def check_font(s):
    ext = "otf" if s.read(0, 4) == b"OTTO" else "ttf"
    count = _number(s, 4, ">H")
    if not 4 <= count <= 64:
        raise Bad
    end, tags = 0, set()
    for i in range(count):
        tag, at, size = struct.unpack(">4s4xII", s.read(12 + 16 * i, 16))
        if at < 12 + 16 * count:
            raise Bad
        tags.add(tag)
        end = max(end, at + size)
    if not {b"head", b"cmap"} <= tags:
        raise Bad
    full = -(-end // 4) * 4
    return _ends(s, full if len(_peek(s, end, full - end)) == full - end else end, ext)


def check_font_collection(s):
    count, end = _number(s, 8, ">I"), 0
    if not 1 <= count <= 256:
        raise Bad
    for i in range(count):
        at = _number(s, 12 + 4 * i, ">I")
        for j in range(min(_number(s, at + 4, ">H"), 64)):
            start, size = struct.unpack(">II", s.read(at + 12 + 16 * j + 8, 8))
            end = max(end, start + size)
    return _ends(s, -(-end // 4) * 4, "ttc")


def check_pcap(s):
    order = "<" if s.read(0, 1) in b"\xd4\x4d" else ">"
    limit = _number(s, 16, order + "I") or 1 << 18
    if _number(s, 4, order + "H") != 2:
        raise Bad
    pos, packets = 24, 0
    while len(head := _peek(s, pos, 16)) == 16:
        when, _, size, real = struct.unpack(order + "4I", head)
        if not when or not size or size > max(limit, 1 << 18) or size > real:
            break
        pos += 16 + size
        s.read(pos - 1, 1)
        packets += 1
    if not packets:
        raise Bad
    return pos, "pcap", False


def check_pcapng(s):
    order = "<" if s.read(8, 4) == b"\x4d\x3c\x2b\x1a" else ">"
    pos, blocks = 0, 0
    while len(head := _peek(s, pos, 8)) == 8:
        kind, size = struct.unpack(order + "II", head)
        if not kind or size < 12 or size % 4 or size > 64 * MIB or \
                _number(s, pos + size - 4, order + "I") != size:
            break
        pos += size
        blocks += 1
    if blocks < 2:
        raise Bad
    return pos, "pcapng", False


def check_hdf5(s):
    version = s.read(8, 1)[0]
    if version in (0, 1) and s.read(13, 1) == b"\x08":
        return _ends(s, _number(s, 40 if version == 0 else 44, "<Q"), "h5", least=96)
    if version in (2, 3) and s.read(9, 1) == b"\x08":
        return _ends(s, _number(s, 28, "<Q"), "h5", least=48)
    raise Bad


def check_npy(s):
    wide = s.read(6, 1) != b"\1"
    size = _number(s, 8, "<I" if wide else "<H")
    head = s.read(12 if wide else 10, min(size, CHUNK))
    kind = re.search(rb"'descr': '[<>|=]([a-zA-Z])(\d+)'", head)
    shape = re.search(rb"'shape': \(([\d, ]*)\)", head)
    if not kind or not shape:
        raise Bad
    total = int(kind[2]) * (4 if kind[1] == b"U" else 1)
    for n in re.findall(rb"\d+", shape[1]):
        total *= int(n)
    return _ends(s, (12 if wide else 10) + size + total, "npy")


def check_parquet(s):
    pos, tail = 4, b""
    while pos < 1 << 34:
        text = tail + s.some(pos)
        base = pos - len(tail)
        for m in re.finditer(b"PAR1", text):
            end = base + m.end()
            if end > 12 and 0 < _number(s, end - 8, "<I") < end - 12 and \
                    not any(_peek(s, end, -end % s.bs)):
                return end, "parquet", False
        pos = base + len(text)
        tail = text[-3:]
    raise Bad


def check_blend(s):
    head = s.read(0, 12)
    if head[7:8] not in (b"_", b"-") or head[8:9] not in (b"v", b"V"):
        raise Bad
    order, size, pos = "<" if head[8:9] == b"v" else ">", 24 if head[7:8] == b"-" else 20, 12
    while True:
        code, length = struct.unpack(order + "4sI", s.read(pos, 8))
        if not re.fullmatch(rb"[A-Z0-9]{2}[A-Z0-9\0]{2}", code):
            raise Bad
        pos += size + length
        if code == b"ENDB":
            return _ends(s, pos, "blend", True)


def check_catalog(s):
    """Translations of a program (gettext)."""
    order = "<" if s.read(0, 1) == b"\xde" else ">"
    count, a, b = struct.unpack(order + "III", s.read(8, 12))
    if not 1 <= count < 1 << 20 or a < 28 or b < 28:
        raise Bad
    end = 0
    for table in (a, b):
        numbers = struct.unpack(f"{order}{2 * count}I", s.read(table, 8 * count))
        end = max(end, max(x + y + 1 for x, y in zip(numbers[::2], numbers[1::2])))
    return _ends(s, end, "mo")


def check_event_log(s):
    return _ends(s, 4096 + 65536 * _number(s, 42, "<H"), "evtx", least=4097)


def check_registry(s):
    if s.read(4096, 4) != b"hbin":
        raise Bad
    return _ends(s, 4096 + _number(s, 40, "<I"), "reg.hive", least=8192, most=1 << 32)


# What a text is, by how it starts.
TEXT_KINDS = tuple((re.compile(pattern), ext) for pattern, ext in (
    (rb"(?is)\s*(<\?xml.{0,400}?)?(<!--.{0,400}?-->\s*)?(<!doctype svg.{0,300}?)?<svg[\s>]", "svg"),
    (rb"(?i)\s*(<!doctype html|<html[\s>])", "html"),
    (rb"(?s)\s*<\?xml.{0,400}?<!doctype html", "html"),
    (rb"(?s)\s*<\?xml.{0,600}?<gpx[\s>]", "gpx"),
    (rb"(?s)\s*<\?xml.{0,600}?<kml[\s>]", "kml"),
    (rb"\s*<\?xml ", "xml"), (rb"<\?php", "php"),
    (rb"#![^\n]{0,60}python", "py"), (rb"#![^\n]{0,60}perl", "pl"),
    (rb"#![^\n]{0,60}(ba|z|da|k|/)sh\b", "sh"), (rb"#![^\n]{0,60}node", "js"),
    (rb"BEGIN:VCARD", "vcf"), (rb"BEGIN:VCALENDAR", "ics"),
    (rb"-----BEGIN [A-Z0-9 ]+-----", "pem"),
    (rb"From \S+@?\S* .{0,40}\d\d:\d\d", "mbox"),
    (rb"(Return-Path|Received|Delivered-To|MIME-Version|Message-ID|X-[\w-]+): ", "eml"),
    (rb"1\r?\n\d\d:\d\d:\d\d,\d{3} --> ", "srt"), (rb"WEBVTT", "vtt"),
    (rb"\[Script Info\]", "ass"), (rb"#EXTM3U", "m3u"), (rb"\[playlist\]", "pls"),
    (rb"\\documentclass|\\input texinfo", "tex"), (rb"\[Desktop Entry\]", "desktop"),
    (rb"\{\s*\"cells\":", "ipynb"), (rb"\{\s*\"[^\"\n]{0,80}\"\s*:|\[\s*\{\s*\"", "json"),
    (rb"-- (MySQL|MariaDB|PostgreSQL) |-- phpMyAdmin|PRAGMA foreign_keys", "sql"),
    (rb"diff --git |--- [^\n]+\n\+\+\+ ", "diff"),
    (rb"solid [^\n]*\n\s*facet ", "stl"), (rb"ISO-10303-21;", "step"),
    (rb"(?s)\s*0\s*\n\s*SECTION\s*\n", "dxf"),
    (rb"#include [<\"]|#ifndef \w+\s*\n#define ", "c"),
))


def text_kind(head):
    if head.startswith(b"\xef\xbb\xbf"):
        head = head[3:]
    return next((ext for pattern, ext in TEXT_KINDS if pattern.match(head)), "txt")


# (offset, magic bytes, usual extension, check)
SIGNATURES = (
    # pictures
    (0, b"\x89PNG\r\n\x1a\n", "png", check_png),
    (0, b"\xff\xd8\xff", "jpg", check_jpeg),
    (0, b"GIF87a", "gif", check_gif),
    (0, b"GIF89a", "gif", check_gif),
    (0, b"BM", "bmp", check_bmp),
    (0, b"II*\0", "tif", check_tiff),
    (0, b"MM\0*", "tif", check_tiff),
    (0, b"IIRO", "orf", check_tiff),
    (0, b"IIRS", "orf", check_tiff),
    (0, b"MMOR", "orf", check_tiff),
    (0, b"IIU\0", "rw2", check_tiff),
    (0, b"FUJIFILMCCD-RAW ", "raf", check_raf),
    (0, b"8BPS", "psd", check_psd),
    (0, b"\0\0\1\0", "ico", check_icon),
    (0, b"\0\0\2\0", "cur", check_icon),
    (0, b"icns", "icns", sized(">I", 4, "icns")),
    (0, b"\0\0\0\x0cjP  \r\n\x87\n", "jp2", check_boxes),
    (0, b"\0\0\0\x0cJXL \r\n\x87\n", "jxl", check_boxes),
    (0, b"\xff\x4f\xff\x51", "j2k", check_j2k),
    (0, b"\x76\x2f\x31\x01", "exr", check_exr),
    (0, b"\xd7\xcd\xc6\x9a", "wmf", check_wmf),
    (40, b" EMF", "emf", check_emf),
    (0, b"AT&TFORM", "djvu", check_djvu),
    # sound
    (0, b"ID3", "mp3", check_mp3),
    *((0, bytes((0xFF, b)), "mp3", check_mp3)
      for b in (0xFB, 0xFA, 0xF3, 0xF2, 0xE3, 0xE2, 0xFD, 0xFC, 0xF5, 0xF4)),
    *((0, bytes((0xFF, b)), "aac", check_aac) for b in (0xF1, 0xF9, 0xF0, 0xF8)),
    (0, b"\x0b\x77", "ac3", check_ac3),
    (0, b"fLaC", "flac", check_flac),
    (0, b"OggS", "ogg", check_ogg),
    (0, b"FORM", "aiff", check_form),
    (0, b"MThd", "mid", check_midi),
    (0, b".snd", "au", check_au),
    (0, b"#!AMR", "amr", check_amr),
    (0, b"wvpk", "wv", check_wavpack),
    (0, b"MAC ", "ape", check_ape),
    (0, b"caff\0\1", "caf", check_caf),
    (0, b"DSD \x1c\0\0\0", "dsf", sized("<Q", 12, "dsf")),
    # video
    (0, b"RIFF", "riff", check_riff),
    (4, b"ftyp", "mp4", check_mp4),
    (4, b"moov", "mov", check_mp4),
    (4, b"mdat", "mov", check_mp4),
    (4, b"wide", "mov", check_mp4),
    (0, b"\x1a\x45\xdf\xa3", "mkv", check_matroska),
    (0, b"FLV\1", "flv", check_flv),
    (0, bytes.fromhex("3026b2758e66cf11a6d900aa0062ce6c"), "wmv", check_asf),
    (0, b"\0\0\1\xba", "mpg", check_mpeg),
    (0, b"G", "ts", check_ts),
    (4, b"G@", "m2ts", check_m2ts),
    (0, b".RMF", "rm", check_realmedia),
    (0, b"FWS", "swf", check_swf),
    (0, b"CWS", "swf", check_swf),
    # documents
    (0, b"%PDF-", "pdf", check_pdf),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "doc", check_ole),
    (0, b"{\\rtf", "rtf", check_rtf),
    (0, b"%!PS", "ps", check_postscript),
    (60, b"BOOKMOBI", "mobi", check_palm),
    (60, b"TEXtREAd", "prc", check_palm),
    (0, b"ITSF", "chm", check_chm),
    (0, b"!BDN", "pst", check_outlook),
    (0, b"\xff\xfe", "txt", check_wide_text),
    (0, b"\xfe\xff", "txt", check_wide_text),
    # archives
    (0, b"PK\x03\x04", "zip", check_zip),
    (0, b"\x1f\x8b\x08", "gz", check_gzip),
    (0, b"7z\xbc\xaf\x27\x1c", "7z", check_7z),
    (0, b"Rar!\x1a\x07", "rar", check_rar),
    (0, b"BZh", "bz2", check_bz2),
    (0, b"\xfd7zXZ\0", "xz", check_xz),
    (0, b"\x28\xb5\x2f\xfd", "zst", check_zstd),
    (0, b"\x04\x22\x4d\x18", "lz4", check_lz4),
    (257, b"ustar", "tar", check_tar),
    (0, b"MSCF\0\0\0\0", "cab", sized("<I", 8, "cab", least=44)),
    (0, b"!<arch>\n", "deb", check_ar),
    (0, b"\xed\xab\xee\xdb", "rpm", check_rpm),
    (0, b"070701", "cpio", check_cpio),
    (0, b"070702", "cpio", check_cpio),
    (0, b"hsqs", "squashfs", check_squashfs),
    (0, b"Cr24", "crx", check_crx),
    # programs, fonts and data
    (0, b"SQLite format 3\0", "sqlite", check_sqlite),
    (0, b"\x7fELF", "elf", check_elf),
    (0, b"MZ", "exe", check_windows_program),
    (0, b"dex\n", "dex", sized("<I", 32, "dex", least=112)),
    (0, b"\0asm\1\0\0\0", "wasm", check_wasm),
    (0, b"\0\1\0\0\0", "ttf", check_font),
    (0, b"OTTO\0", "otf", check_font),
    (0, b"true\0", "ttf", check_font),
    (0, b"ttcf", "ttc", check_font_collection),
    (0, b"wOFF", "woff", sized(">I", 8, "woff", least=44)),
    (0, b"wOF2", "woff2", sized(">I", 8, "woff2", least=48)),
    (0, b"glTF\2\0\0\0", "glb", sized("<I", 8, "glb")),
    (0, b"BLENDER", "blend", check_blend),
    (0, b"\xd4\xc3\xb2\xa1", "pcap", check_pcap),
    (0, b"\xa1\xb2\xc3\xd4", "pcap", check_pcap),
    (0, b"\x4d\x3c\xb2\xa1", "pcap", check_pcap),
    (0, b"\x0a\x0d\x0d\x0a", "pcapng", check_pcapng),
    (0, b"\x89HDF\r\n\x1a\n", "h5", check_hdf5),
    (0, b"\x93NUMPY", "npy", check_npy),
    (0, b"PAR1", "parquet", check_parquet),
    (0, b"\xde\x12\x04\x95", "mo", check_catalog),
    (0, b"\x95\x04\x12\xde", "mo", check_catalog),
    (0, b"ElfFile\0", "evtx", check_event_log),
    (0, b"regf", "hive", check_registry),
    *((0, m, "torrent", check_torrent) for m in (
        b"d8:announce", b"d10:created by", b"d13:announce-list", b"d7:comment", b"d4:info",
        b"d13:creation date")),
)
_BY_START, _LATER = {}, []
for _entry in SIGNATURES:
    if _entry[0]:
        _LATER.append(_entry)
    else:
        _BY_START.setdefault(_entry[1][0], []).append(_entry)


def matching(data):
    """The signatures that these first bytes of a file fit."""
    return [e for e in (*_BY_START.get(data[0], ()), *_LATER) if data.startswith(e[1], e[0])] \
        if data else []


def checks_for(data):
    """The checks to try on a file that starts like this."""
    found = matching(data)
    checks = list(dict.fromkeys(e[3] for e in found))
    # Words can start like some formats do, as in "BMW".
    if all(len(e[1]) <= 5 and e[1].isascii() and e[1].decode().isprintable() for e in found) \
            and data and data[0] >= 9 and looks_like_text(data):
        checks.append(check_text)
    return checks


def looks_like_text(block):
    if CONTROL.search(block, 0, 64):
        # Allow a very short file: text, then nothing but zeros.
        if CONTROL.search(block.rstrip(b"\0")):
            return False
    return True


def extension(stream, head):
    """The usual extension of a whole file, or "" if it is of no known type."""
    for check in checks_for(head):
        try:
            return check(stream)[1]
        except FAULTS:
            continue
    found = [e for e in matching(head) if len(e[1]) >= 4]
    return found[0][2] if found else ""
