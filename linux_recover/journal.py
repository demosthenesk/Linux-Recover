# SPDX-License-Identifier: GPL-2.0-or-later
"""Reader for the ext3/ext4 journal (jbd2).

The journal is a ring of recent copies of metadata blocks. Old copies stay
there until the ring comes round and overwrites them, and they are the main
source of what a deleted file looked like before it was deleted.
"""

import struct

MAGIC = 0xC03B3998
MAGIC_BYTES = struct.pack(">I", MAGIC)
DESCRIPTOR, COMMIT, SB_V1, SB_V2, REVOKE = 1, 2, 3, 4, 5

INCOMPAT_64BIT = 0x02
INCOMPAT_CSUM_V2 = 0x08
INCOMPAT_CSUM_V3 = 0x10
INCOMPAT_FAST_COMMIT = 0x20

TAG_ESCAPE, TAG_SAME_UUID, TAG_LAST = 1, 2, 8


class JournalError(Exception):
    pass


class Journal:
    """`read(n)` returns block n of the journal; `length` is its block count."""

    def __init__(self, read, length, block_size):
        self._read = read
        self.block_size = block_size
        sb = read(0)
        magic, kind = struct.unpack_from(">II", sb, 0)
        if magic != MAGIC or kind not in (SB_V1, SB_V2):
            raise JournalError("the journal has no valid superblock")
        bs, maxlen, self.first, self.sequence, self.start = struct.unpack_from(">5I", sb, 0x0C)
        if bs != block_size:
            raise JournalError("the journal block size does not match the filesystem")
        self.incompat = struct.unpack_from(">I", sb, 0x28)[0] if kind == SB_V2 else 0
        self.end = min(maxlen, length)
        self.fast_commit = bool(self.incompat & INCOMPAT_FAST_COMMIT)
        if self.fast_commit:
            self.end -= struct.unpack_from(">I", sb, 0x54)[0] or 256
        if not 0 < self.first < self.end:
            raise JournalError("the journal superblock is damaged")
        # filesystem block -> [(sequence, journal block, escaped)], oldest first
        self.copies = {}
        self.transactions = set()
        self._scan()

    def _next(self, n):
        return n + 1 if n + 1 < self.end else self.first

    def _tags(self, data):
        v3 = self.incompat & INCOMPAT_CSUM_V3
        v2 = self.incompat & INCOMPAT_CSUM_V2
        wide = self.incompat & INCOMPAT_64BIT
        size = 16 if v3 else 8 + (4 if wide else 0) + (2 if v2 else 0)
        pos, limit = 12, self.block_size - (4 if v2 or v3 else 0)
        while pos + size <= limit:
            if v3:
                block, flags, high = struct.unpack_from(">III", data, pos)
            else:
                block, _, flags = struct.unpack_from(">IHH", data, pos)
                high = struct.unpack_from(">I", data, pos + 8)[0] if wide else 0
            if wide:
                block |= high << 32
            pos += size
            if not flags & TAG_SAME_UUID:
                pos += 16
            yield block, bool(flags & TAG_ESCAPE)
            if flags & TAG_LAST:
                return

    def _descriptor_blocks(self, n, seq, data):
        """[(fs block, journal block, escaped)] and the journal block after them."""
        found = []
        n = self._next(n)
        for block, escaped in self._tags(data):
            head = self._read(n)[:12]
            if head[:4] == MAGIC_BYTES:
                # Data never starts with the magic (it is escaped), so a newer
                # transaction has overwritten the rest of this one.
                break
            found.append((block, n, escaped))
            n = self._next(n)
        return found, n

    def _scan(self):
        """Index every block copy in the ring, replayed or not."""
        for n in range(self.first, self.end):
            data = self._read(n)
            if data[:4] != MAGIC_BYTES:
                continue
            kind, seq = struct.unpack_from(">II", data, 4)
            if kind != DESCRIPTOR:
                continue
            for block, where, escaped in self._descriptor_blocks(n, seq, data)[0]:
                self.copies.setdefault(block, []).append((seq, where, escaped))
                self.transactions.add(seq)
        for entries in self.copies.values():
            entries.sort()

    def read_copy(self, where, escaped):
        data = self._read(where)
        return MAGIC_BYTES + data[4:] if escaped else data

    def pending(self):
        """Blocks a mount would replay, as {fs block: data}. Nothing is written."""
        if not self.start:
            return {}
        writes, revoked = [], {}
        n, seq = self.start, self.sequence
        current, steps = [], 0
        while steps <= self.end:
            data = self._read(n)
            magic, kind, found_seq = struct.unpack_from(">III", data, 0)
            if magic != MAGIC or found_seq != seq:
                break
            before = n
            if kind == DESCRIPTOR:
                blocks, n = self._descriptor_blocks(n, seq, data)
                current += [("w", seq, *b) for b in blocks]
            elif kind == REVOKE:
                size = 8 if self.incompat & INCOMPAT_64BIT else 4
                used = min(struct.unpack_from(">I", data, 12)[0], self.block_size)
                for pos in range(16, used - size + 1, size):
                    current.append(("r", seq, int.from_bytes(data[pos:pos + size], "big")))
                n = self._next(n)
            elif kind == COMMIT:
                for item in current:
                    if item[0] == "w":
                        writes.append(item[1:])
                    else:
                        revoked[item[2]] = item[1]
                current = []
                seq += 1
                n = self._next(n)
            else:
                break
            steps += (n - before) % (self.end - self.first) or 1
        result = {}
        for seq, block, where, escaped in writes:
            if revoked.get(block, -1) < seq:
                result[block] = (where, escaped)
        return {b: self.read_copy(*w) for b, w in result.items()}
