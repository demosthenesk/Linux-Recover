# SPDX-License-Identifier: GPL-2.0-or-later
"""Unpack the kinds of compression that Btrfs uses.

zlib comes with Python. zstd and LZO use the system's own libraries.
"""

import ctypes
import ctypes.util
import struct
import zlib
from functools import cache


class Missing(OSError):
    """A library is needed that this system does not have."""


@cache
def _library(name, file):
    try:
        return ctypes.CDLL(file)
    except OSError:
        found = ctypes.util.find_library(name)
        if found:
            return ctypes.CDLL(found)
    raise Missing(f"this file is packed with {name}; install the package lib{name} to read it")


def unzlib(data, size, _=4096):
    try:
        return zlib.decompressobj().decompress(data, size)
    except zlib.error as e:
        raise ValueError(str(e)) from None


def unzstd(data, size, _=4096):
    lib = _library("zstd", "libzstd.so.1")
    for name in ("ZSTD_findFrameCompressedSize", "ZSTD_decompress"):
        getattr(lib, name).restype = ctypes.c_size_t
    lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
    used = lib.ZSTD_findFrameCompressedSize(data, ctypes.c_size_t(len(data)))
    if lib.ZSTD_isError(used):
        raise ValueError("damaged zstd data")
    room = max(size, 1 << 17)           # the most that Btrfs packs together
    out = ctypes.create_string_buffer(room)
    done = lib.ZSTD_decompress(out, ctypes.c_size_t(room), data, ctypes.c_size_t(used))
    if lib.ZSTD_isError(done):
        raise ValueError("damaged zstd data")
    return out.raw[:min(done, size)]


def unlzo(data, size, page=4096):
    """Btrfs packs each block by itself, with the length of each in front."""
    lib = _library("lzo2", "liblzo2.so.2")
    total, = struct.unpack_from("<I", data)
    if not 4 <= total <= len(data):
        raise ValueError("damaged LZO data")
    out, at = [], 4
    while at + 4 <= total and len(out) * page < size:
        if page - at % page < 4:
            at += page - at % page      # a length is never split between blocks
        length, = struct.unpack_from("<I", data, at)
        at += 4
        if not length or at + length > len(data):
            raise ValueError("damaged LZO data")
        room = ctypes.create_string_buffer(page)
        done = ctypes.c_size_t(page)
        if lib.lzo1x_decompress_safe(data[at:at + length], ctypes.c_size_t(length), room,
                                     ctypes.byref(done), None):
            raise ValueError("damaged LZO data")
        out.append(room.raw[:done.value])
        at += length
    return b"".join(out)[:size]
