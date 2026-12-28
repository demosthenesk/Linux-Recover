# SPDX-License-Identifier: GPL-2.0-or-later
"""Find old copies of inodes in the log of an XFS filesystem.

The log is a ring of records. Each record holds pieces of transactions, and a
transaction lists changed things, each as a few regions of bytes: for an inode
a description, its fixed part, and often its contents or list of pieces.
"""

import struct

SECTOR = 512
MAGIC = b"\xfe\xed\xba\xbe"
PER_HEADER = 32768 // SECTOR        # sectors that one header sector can describe
CONTINUES, CONTINUED = 4, 8
INODE = 0x123B
FIRST_TYPE, LAST_TYPE = 0x1236, 0x1250
HAS_LOCAL, HAS_EXTENTS = 2, 4


def _records(fs, progress):
    """Yield the contents of each record that is still whole, oldest first."""
    start, total = fs.linear(fs.log_start) * fs.block_size, fs.log_blocks * fs.block_size
    sectors, heads = total // SECTOR, []
    for at in range(0, total, 1 << 20):
        if progress:
            progress("journal", at // fs.block_size, fs.log_blocks)
        data = fs.dev.read(start + at, min(1 << 20, total - at))
        found = data.find(MAGIC)
        while found >= 0:
            if found % SECTOR == 0:
                head = data[found:found + SECTOR]
                heads.append((struct.unpack_from(">Q", head, 16)[0], (at + found) // SECTOR, head))
            found = data.find(MAGIC, found + 1)

    def read(sector, count):
        sector %= sectors
        first = min(count, sectors - sector)
        data = fs.dev.read(start + sector * SECTOR, first * SECTOR)
        return data if first == count else data + read(0, count - first)

    for _, sector, head in sorted(heads, key=lambda h: h[:2]):
        cycle, version, length = struct.unpack_from(">III", head, 4)
        if head[304:320] != fs.identity and head[304:320] != fs.dev.read(32, 16):
            continue
        size, = struct.unpack_from(">I", head, 320)
        headers = max(-(-size // 32768), 1) if version & 2 else 1
        count = -(-length // SECTOR)
        if not length or headers > 8 or count > headers * PER_HEADER or count > sectors:
            continue
        data = read(sector, headers + count)
        words = data[44:300] + b"".join(data[i * SECTOR + 4:i * SECTOR + 260]
                                        for i in range(1, headers))
        body = bytearray(data[headers * SECTOR:])
        for i in range(count):
            # The first word of each sector is swapped for the round it was
            # written in, which shows if a newer record has replaced it.
            stamp, = struct.unpack_from(">I", body, i * SECTOR)
            wrapped = sector + headers + i >= sectors
            if stamp != cycle and not (wrapped and stamp == cycle + 1):
                del body[i * SECTOR:]
                break
            body[i * SECTOR:i * SECTOR + 4] = words[4 * i:4 * i + 4]
        yield bytes(body[:length])


def _regions(fs, progress):
    """Yield (transaction, bytes) for each region, joining those that were split."""
    open_parts = {}
    for body in _records(fs, progress):
        at = 0
        while at + 12 <= len(body):
            tid, length, _, flags = struct.unpack_from(">IIBB", body, at)
            at += 12
            if at + length > len(body):
                break
            data = body[at:at + length]
            at += length
            if flags & CONTINUED:
                if tid not in open_parts:
                    continue
                data = open_parts.pop(tid) + data
            if flags & CONTINUES:
                open_parts[tid] = data
            elif data:
                yield tid, data


def logged_inodes(fs, progress=None):
    """Yield (inode, fixed part, "local" or "extents" or None, contents), oldest first."""
    if not fs.log_start or not fs.log_blocks:
        fs.warnings.append("the log is on another disk, so old sizes and names are missing")
        return
    waiting = {}            # transaction -> (regions still to come, regions so far)
    for tid, data in _regions(fs, progress):
        left, parts = waiting.pop(tid, (0, None))
        if not left:
            if len(data) < 4:
                continue
            kind, count = struct.unpack_from("<HH", data)
            if not FIRST_TYPE <= kind <= LAST_TYPE or not 1 <= count <= 1 << 12:
                continue
            left, parts = count, [] if kind == INODE and len(data) >= 56 else None
        if parts is not None:
            parts.append(data)
        if left > 1:
            waiting[tid] = left - 1, parts
        elif parts and len(parts) > 1 and len(parts[1]) >= 176 and parts[1][:2] == b"NI":
            fields, _, _, number = struct.unpack_from("<IHH4xQ", parts[0], 4)
            what = "local" if fields & HAS_LOCAL else "extents" if fields & HAS_EXTENTS else None
            if len(parts) < 3:
                what = None
            yield number, parts[1], what, parts[2] if what else b""
