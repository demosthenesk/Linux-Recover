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

import struct
from collections import OrderedDict

from .filetypes import FAULTS, Bad, Whole, check_text, checks_for, extension, matching

CHUNK = 1 << 16
MIB = 1 << 20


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
    checks = checks_for(data)
    if not checks:
        return None
    bs = free.fs.block_size
    for blocks in maps.layouts(block) if maps else ():
        for check in checks:
            stream = Stream(free, block, known=blocks)
            try:
                length, ext, _ = check(stream)
            except FAULTS:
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
            except FAULTS:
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
        for *_, check in matching(data):
            length, _, verified = check(stream)
            if verified and length == item.size:
                return True
    except (*FAULTS, OSError, EOFError):
        pass
    return False


def extension_of(fs, item):
    """What a deleted file without a name contains, as an extension."""
    if item.data is not None:
        return extension(Whole(item.data), item.data[:4096])
    if not item.map or item.decode or not item.map.runs or item.map.runs[0][0]:
        return ""
    blocks = [p + i for _, p, c, u in item.map.runs if not u for i in range(c)]
    if not blocks:
        return ""
    stream = Stream(FreeSpace(fs), blocks[0], known=blocks)
    try:
        return extension(stream, fs.read_blocks(blocks[0], 1))
    except (OSError, EOFError):
        return ""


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
