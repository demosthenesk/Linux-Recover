# SPDX-License-Identifier: GPL-2.0-or-later
"""Save deleted files to a folder on another disk."""

import contextlib
import json
import os
import pwd
import re
import stat

from .device import on_source
from .fsbase import GOOD, LOST, PARTIAL, SAVED

CHUNK_BLOCKS = 256


class RecoverError(Exception):
    pass


def read_range(fs, item):
    """Yield (position, bytes) for a deleted file. Gaps are not yielded.

    Blocks that belong to another file now are left out: what they hold is not
    this file's data.
    """
    if item.data is not None:
        yield 0, item.data
        return
    if item.decode:
        yield from item.decode(fs, item)
        return
    size, bs = item.size, fs.block_size
    for logical, physical, count, unwritten in item.map.runs:
        if unwritten:
            continue
        clean = fs.allocated_in(physical, count) == 0
        step = CHUNK_BLOCKS if clean else 1
        for i in range(0, count, step):
            n = min(step, count - i)
            pos = (logical + i) * bs
            if pos >= size:
                break
            if clean or not fs.allocated_in(physical + i, 1):
                yield pos, fs.read_blocks(physical + i, n)[:size - pos]


def safe_parts(path):
    """Path components from the disk, made safe to create under a folder."""
    parts = []
    for part in path.split(b"/"):
        if part in (b"", b".", b".."):
            part = b"_" * len(part)
        if part:
            parts.append(part[:255])
    return parts


def invoking_user():
    """(uid, gid) of the person who used sudo or pkexec, or None."""
    if os.geteuid() != 0:
        return None
    for name in ("SUDO_UID", "PKEXEC_UID"):
        if os.environ.get(name, "").isdigit():
            uid = int(os.environ[name])
            try:
                return uid, pwd.getpwuid(uid).pw_gid
            except KeyError:
                return uid, uid
    return None


class Destination:
    """A new or empty folder that recovered files are written to."""

    def __init__(self, folder, source):
        self.root = os.fsencode(os.path.abspath(folder))
        existing = self.root
        while not os.path.isdir(existing):
            existing = os.path.dirname(existing)
        if on_source(source, existing):
            raise RecoverError("the destination is on the disk being recovered; "
                               "choose another disk")
        try:
            if os.listdir(self.root):
                raise RecoverError(f"{folder} is not empty; choose a new or empty folder")
        except FileNotFoundError:
            pass
        os.makedirs(self.root, exist_ok=True)
        self.owner = invoking_user()
        self.give(self.root)
        self.strict = self._is_strict()

    def _is_strict(self):
        """True on FAT, exFAT and NTFS, which do not allow every name."""
        probe = os.path.join(self.root, b".linux-recover?:")
        try:
            os.close(os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
            os.unlink(probe)
        except OSError:
            return True
        return False

    def _clean(self, parts):
        if not self.strict:
            return parts
        return [re.sub(r'[<>:"|?*\\\x00-\x1f]|[. ]$', "_", p.decode("utf-8", "replace")
                       ).encode()[:255] for p in parts]

    def free_space(self):
        st = os.statvfs(self.root)
        return st.f_bavail * st.f_frsize

    def give(self, target):
        """With sudo, hand files to the person who ran it."""
        if self.owner:
            with contextlib.suppress(PermissionError):      # FAT has no owners
                os.chown(target, *self.owner, follow_symlinks=False)

    def folder(self, parts):
        target = self.root
        for part in self._clean(parts):
            target = os.path.join(target, part)
            try:
                os.mkdir(target)
                self.give(target)
            except FileExistsError:
                if not stat.S_ISDIR(os.lstat(target).st_mode):
                    raise RecoverError(f"{os.fsdecode(target)} is in the way") from None
        return target

    def place(self, parts, tag):
        """A path that does not exist yet; `tag` is added if the name is taken."""
        folder, name = self.folder(parts[:-1]), self._clean(parts[-1:])[0]
        stem, dot, ext = name.rpartition(b".")
        if not stem:
            stem, dot, ext = name, b"", b""
        n = 0
        while os.path.lexists(os.path.join(folder, name)):
            n += 1
            extra = b" (%s)" % tag if n == 1 else b" (%s %d)" % (tag, n)
            name = stem[:255 - len(extra + dot + ext)] + extra + dot + ext
        return os.path.join(folder, name)

    def create(self, target):
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        self.give(target)
        return os.fdopen(fd, "wb")

    def relative(self, target):
        return os.fsdecode(os.path.relpath(target, self.root))


def sniff_extension(head):
    from .carve import SIGNATURES
    for offset, magic, ext, _ in SIGNATURES:
        if head[offset:offset + len(magic)] == magic:
            return b"." + ext.encode()
    return b""


def parts_for(item, head=b""):
    """Where a file goes, under recovered/ or partial/."""
    top = [b"partial"] if item.status == PARTIAL else [b"recovered"]
    if item.path is None:
        name = b"inode_%d" % item.ino + sniff_extension(head)
        return [*top, b"unnamed files", name]
    if not item.path_complete:
        top.append(b"unknown folder")
    return top + safe_parts(item.path)


def savable(items):
    return [i for i in items if i.type in SAVED and i.status != LOST and not i.unsupported
            and (i.map is not None or i.data is not None or i.is_dir)]


def space_needed(fs, items):
    total = 0
    for item in savable(items):
        if item.type == stat.S_IFREG and item.map and item.data is None:
            blocks = sum(r[2] for r in item.map.runs) * fs.block_size
            total += max(blocks, item.size or 0) if item.decode else blocks
    return total


def recover(fs, items, dest, progress=None):
    """Write items to a Destination. Returns one report row per item."""
    items = savable(items)
    need = space_needed(fs, items)
    if need > dest.free_space():
        raise RecoverError(f"the destination needs {need} bytes free and has "
                           f"{dest.free_space()}")
    rows, folders = [], []
    # Folders first, so that no file takes a folder's name. Links last, so that
    # nothing is ever written through one.
    order = {stat.S_IFDIR: 0, stat.S_IFREG: 1, stat.S_IFLNK: 2}
    done = 0

    def advance(count):
        nonlocal done
        done += count
        if progress:
            progress("saving", min(done, need), need)

    for item in sorted(items, key=lambda i: order[i.type]):
        advance(0)
        row = {"inode": item.ino, "original": os.fsdecode(item.path) if item.path else None,
               "status": item.status, "note": item.note, "saved_as": None}
        rows.append(row)
        try:
            if item.type == stat.S_IFDIR:
                if item.path is None:
                    continue
                target = dest.folder([b"recovered", *parts_for(item)[1:]])
                folders.append((target, item))
            elif item.type == stat.S_IFREG:
                target = _save_file(fs, item, dest, advance)
            else:
                link = b"".join(d for _, d in read_range(fs, item)).split(b"\0")[0]
                target = dest.place(parts_for(item), b"inode %d" % item.ino)
                os.symlink(link, target)
                dest.give(target)
            row["saved_as"] = dest.relative(target)
        except (OSError, EOFError, RecoverError, ValueError) as e:
            row["status"], row["note"] = "failed", str(e)
    for target, item in reversed(folders):
        _stamp(target, item)
    return rows


def _save_file(fs, item, dest, advance):
    out = target = None
    try:
        for pos, data in read_range(fs, item):
            if out is None:
                target = dest.place(parts_for(item, data if pos == 0 else b""),
                                    b"inode %d" % item.ino)
                out = dest.create(target)
            out.seek(pos)
            out.write(data)
            advance(len(data))
        if out is None:
            target = dest.place(parts_for(item), b"inode %d" % item.ino)
            out = dest.create(target)
        out.truncate(item.size)
    except BaseException:
        if out:
            out.close()
            os.unlink(target)
        raise
    out.close()
    _stamp(target, item)
    return target


def _stamp(target, item):
    # Permissions, without set-uid and similar, and still usable by the owner.
    mode = item.mode or (0o755 if item.is_dir else 0o644)
    with contextlib.suppress(PermissionError):              # FAT has no permissions
        os.chmod(target, mode & 0o777 | (0o700 if item.is_dir else 0o600))
    if item.modified_at is not None:
        os.utime(target, (item.modified_at, item.modified_at))


def write_report(dest, source, rows, carved):
    target = os.path.join(dest.root, b"report.json")
    with dest.create(target) as f:
        f.write(json.dumps({"source": source, "files": rows, "found_by_type": carved},
                           indent=1).encode())
    with contextlib.suppress(PermissionError):
        os.chmod(target, 0o644)


def good_blocks(items):
    """Runs of blocks already accounted for by files rated good."""
    return [(p, c) for i in items if i.status == GOOD and i.map for _, p, c, u in i.map.runs
            if not u]
