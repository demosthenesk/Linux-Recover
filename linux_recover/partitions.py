# SPDX-License-Identifier: GPL-2.0-or-later
"""Find the filesystems inside an image or disk."""

import struct

from .formats import probe

SECTOR_SIZES = (512, 4096)
EXTENDED = (0x05, 0x0F, 0x85)


def _gpt(device, sector):
    head = device.read(sector, 92)
    if head[:8] != b"EFI PART":
        return []
    table, count, size = struct.unpack_from("<QII", head, 72)
    if not 128 <= size <= 4096 or count > 1024:
        return []
    starts = []
    for i in range(count):
        kind, first = struct.unpack("<16s16xQ", device.read(table * sector + i * size, 40))
        if any(kind):
            starts.append(first * sector)
    return starts


def _mbr(device, sector):
    def entries(at):
        data = device.read(at * sector, 512)
        if data[510:] != b"\x55\xaa":
            return []
        found = [struct.unpack_from("<4xB3xII", data, 446 + 16 * i) for i in range(4)]
        return [(kind, first) for kind, first, count in found if kind and first and count]

    starts = []
    for kind, first in entries(0):
        if kind not in EXTENDED:
            starts.append(first * sector)
            continue
        at, seen = first, set()         # a chain of tables for logical partitions
        while at not in seen and len(seen) < 128:
            seen.add(at)
            following = None
            for kind, offset in entries(at):
                if kind in EXTENDED:
                    following = first + offset
                else:
                    starts.append((at + offset) * sector)
            if following is None:
                break
            at = following
    return starts


def find_filesystems(device):
    """[(offset, (type, label, size))] of what can be read on this disk or image."""
    whole = probe(device)
    if whole:
        return [(0, whole)]
    found = {}
    for sector in SECTOR_SIZES:
        for reader in (_gpt, _mbr):
            try:
                starts = reader(device, sector)
            except EOFError:
                continue
            for offset in starts:
                if offset < device.size and (what := probe(device, offset)):
                    found[offset] = what
    return sorted(found.items())
