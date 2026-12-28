# SPDX-License-Identifier: GPL-2.0-or-later
"""Find deleted files and folders.

Three sources are combined: inodes that are marked deleted, older copies of
inodes and directories in the journal, and names left in directory blocks.

One inode number can have belonged to several files over time. The inode's
generation number tells them apart, so (inode, generation) identifies a file.
"""

import stat

from .extfs import DIRENT_TYPES, FL_ENCRYPT, FL_EXTENTS, FL_INLINE_DATA, ROOT_INO, ExtError, Inode
from .fsbase import LOST, DeletedFile, in_order

NOW = float("inf")      # "sequence number" of what is on the disk now


class _History:
    """What is known about one (inode, generation)."""

    __slots__ = ("ino", "generation", "live", "dead", "current", "is_live")

    def __init__(self, ino, generation):
        self.ino, self.generation = ino, generation
        self.live = []          # [(sequence, Inode)] while it was linked
        self.dead = []          # [(sequence, Inode)] after it was unlinked
        self.current = None     # the inode on the disk now, if it is still this file
        self.is_live = False    # it exists now, so it is not deleted

    @property
    def mode_type(self):
        for copies in (self.live, self.dead):
            if copies:
                return copies[-1][1].type
        return self.current.type if self.current else 0

    @property
    def dead_seq(self):
        return self.dead[0][0] if self.dead else NOW

    def distance(self, seq):
        """How far a sequence number is from the time this file existed."""
        if self.is_live:
            last = NOW
        elif self.dead:
            last = self.dead[0][0]
        else:
            last = self.live[-1][0] if self.live else NOW
        first = self.live[0][0] if self.live else (0 if self.current else last)
        if first <= seq <= last:
            return 0
        return first - seq if seq < first else (seq - last if last != NOW else 0)


class DeletedScanner:
    def __init__(self, fs, progress=None):
        self.fs = fs
        self.progress = progress or (lambda *a: None)
        self.histories = {}     # ino -> {generation: _History}
        self.names = {}         # (ino, generation) -> [(sequence, parent key, name)]
        self.owners = {}        # directory block -> {folder key: (first, last sequence)}
        self.live_paths = {ROOT_INO: b""}
        self._current = {}

    # -- collecting ------------------------------------------------------

    def _history(self, ino, generation):
        return self.histories.setdefault(ino, {}).setdefault(
            generation, _History(ino, generation))

    def _current_inode(self, ino):
        if ino not in self._current:
            try:
                self._current[ino] = self.fs.inode(ino)
            except (ExtError, EOFError):
                self._current[ino] = None
        return self._current[ino]

    def _collect_inodes(self):
        fs = self.fs
        for ino in fs.deleted_inode_numbers(lambda a, b: self.progress("inodes", a, b)):
            inode = fs.inode(ino)
            if inode.valid:
                self._history(ino, inode.generation).current = inode
        if not fs.journal:
            return
        total = len(fs.journal.copies)
        for n, (block, copies) in enumerate(fs.journal.copies.items()):
            self.progress("journal", n, total)
            if fs.table_first_inode(block) is None:
                continue
            for seq, where, escaped in copies:
                data = fs.journal.read_copy(where, escaped)
                for ino, raw in fs.inodes_in_block(block, data):
                    if ino != ROOT_INO and ino < fs.sb.first_ino or ino > fs.sb.inodes_count \
                            or not any(raw[:2]):
                        continue
                    inode = Inode(ino, raw)
                    if not inode.valid:
                        continue
                    history = self._history(ino, inode.generation)
                    (history.live if inode.links else history.dead).append((seq, inode))
        for ino, versions in self.histories.items():
            now = self._current_inode(ino)
            if now and now.generation in versions and now.valid:
                versions[now.generation].current = now
                versions[now.generation].is_live = now.links > 0

    def _own(self, inode, key, seq, read=None):
        try:
            bmap = self.fs.block_map(inode, read)
        except (ExtError, EOFError):
            return
        for _, physical, count, unwritten in bmap.runs:
            if unwritten or count > self.fs.sb.blocks_per_group:
                continue
            for block in range(physical, physical + count):
                spans = self.owners.setdefault(block, {})
                first, last = spans.get(key, (seq, seq))
                spans[key] = (min(first, seq), max(last, seq))

    def _add_names(self, entries, parent, seq):
        for live, ino, ftype, name in entries:
            if name in (b".", b".."):
                continue
            versions = self.histories.get(ino)
            if not versions:
                continue
            kind = DIRENT_TYPES.get(ftype)
            options = [h for h in versions.values() if not kind or h.mode_type == kind]
            if live and seq == NOW:
                options = [h for h in options if h.is_live]
            elif not live and seq == NOW:
                # A leftover name says nothing about when it was removed.
                options = [h for h in options if not h.is_live]
            if not options:
                continue
            best = min(options, key=lambda h: (h.distance(seq), h.is_live))
            self.names.setdefault((ino, best.generation), []).append(
                (seq if live else -1, parent, name))

    def _walk_live(self):
        """Read every existing folder: its path, and names left in its blocks."""
        fs, queue, seen = self.fs, [ROOT_INO], {ROOT_INO}
        while queue:
            ino = queue.pop()
            inode = self._current_inode(ino)
            if not inode or not inode.is_dir:
                continue
            key = (ino, inode.generation)
            blocks = []
            if inode.flags & FL_INLINE_DATA:
                blocks.append(fs.inline_dir_entries(inode))
            else:
                self._own(inode, key, NOW)
                try:
                    runs = fs.block_map(inode).runs
                except (ExtError, EOFError):
                    runs = []
                for _, physical, count, _ in runs:
                    for block in range(physical, physical + count):
                        try:
                            blocks.append(fs.dir_entries(fs.read_block(block)) or [])
                        except (ExtError, EOFError):
                            continue
            for entries in blocks:
                self._add_names(entries, key, NOW)
                for live, child, ftype, name in entries:
                    if not live or name in (b".", b"..") or child in seen:
                        continue
                    if ftype == 2 or (not ftype and (c := self._current_inode(child))
                                      and c.is_dir):
                        seen.add(child)
                        self.live_paths[child] = self.live_paths[ino] + b"/" + name
                        queue.append(child)
            self.progress("folders", len(seen) - len(queue), len(seen))

    def _old_reader(self, history):
        """Map blocks as they were before this file was deleted."""
        fs, before = self.fs, history.dead_seq

        def read(block, check):
            if fs.journal:
                for seq, where, escaped in reversed(fs.journal.copies.get(block, ())):
                    if seq < before:
                        data = fs.journal.read_copy(where, escaped)
                        if check(data):
                            return data
            try:
                data = fs.read_block(block)
            except (ExtError, EOFError):
                return None
            return data if check(data) else None
        return read

    def _collect_old_folders(self):
        fs = self.fs
        folders = [h for v in self.histories.values() for h in v.values()
                   if h.mode_type == stat.S_IFDIR]
        for history in folders:
            key = (history.ino, history.generation)
            read = self._old_reader(history)
            for seq, inode in history.live:
                if inode.flags & FL_INLINE_DATA:
                    self._add_names(fs.inline_dir_entries(inode), key, seq)
                else:
                    self._own(inode, key, seq, read)
            if history.current and not history.is_live and history.current.has_map:
                self._own(history.current, key, history.dead[0][0] if history.dead else 0, read)

        if fs.journal:
            for block, copies in fs.journal.copies.items():
                if fs.table_first_inode(block) is not None:
                    continue
                for seq, where, escaped in copies:
                    data = fs.journal.read_copy(where, escaped)
                    # Without a known owner, only a folder's first block says
                    # which folder it is.
                    if block not in self.owners and data[8:12] not in (b".\0\0\0",):
                        continue
                    entries = fs.dir_entries(data)
                    if entries:
                        self._add_names(entries, self._folder_key(block, entries, seq), seq)

        # Blocks of deleted folders that nothing has overwritten yet.
        for block, spans in list(self.owners.items()):
            key = max(spans, key=lambda k: spans[k][1])
            if spans[key][1] == NOW or self._is_live(key):
                continue
            try:
                entries = fs.dir_entries(fs.read_block(block))
            except (ExtError, EOFError):
                continue
            if entries and entries[0][3] == b"." and entries[0][1] != key[0]:
                continue
            if entries:
                self._add_names(entries, key, spans[key][1])

    def _is_live(self, key):
        history = self.histories.get(key[0], {}).get(key[1])
        return history.is_live if history else key[0] in self.live_paths

    def _folder_key(self, block, entries, seq):
        """Which folder a journal copy of a directory block belongs to."""
        ino = entries[0][1] if entries[0][3] == b"." else None
        spans = {k: s for k, s in self.owners.get(block, {}).items()
                 if ino is None or k[0] == ino}
        if spans:
            def gap(k):
                first, last = spans[k]
                return first - seq if seq < first else max(seq - last, 0)
            return min(spans, key=gap)
        if ino is None:
            return None
        versions = [h for h in self.histories.get(ino, {}).values()
                    if h.mode_type == stat.S_IFDIR]
        if versions:
            return ino, min(versions, key=lambda h: h.distance(seq)).generation
        now = self._current_inode(ino)
        return (ino, now.generation) if now and now.is_dir and now.links else None

    # -- results ---------------------------------------------------------

    def _path(self, key, seen=()):
        """(path, complete) for a file or folder, or (None, False)."""
        if key[0] in self.live_paths and self._is_live(key):
            return self.live_paths[key[0]], True
        names = self.names.get(key)
        if not names or key in seen:
            return None, False
        _, parent, name = max(names, key=lambda n: (n[1] is not None, n[0]))
        if parent is None:
            return name, False
        folder, complete = self._path(parent, (*seen, key))
        if folder is None:
            return b"inode_%d/%s" % (parent[0], name), False
        return folder + b"/" + name, complete

    def _build(self, history):
        """Choose the best surviving copy of a deleted file's inode."""
        fs, now = self.fs, history.current
        if history.live:
            # The last copy from while the file still existed.
            inode, source = history.live[-1][1], "journal"
        elif now and now.has_map:
            inode, source = now, "inode"
        else:
            mapped = [i for _, i in history.dead if i.has_map]
            inode, source = (mapped[0], "journal") if mapped else (None, "none")
        dtimes = [i.dtime for i in [now, *(i for _, i in reversed(history.dead))] if i]
        # While a deleted file is still open, dtime holds an inode number.
        deleted_at = next((t for t in dtimes if t > fs.sb.inodes_count), None)
        path, complete = self._path((history.ino, history.generation))
        result = DeletedFile(history.ino, history.generation, history.mode_type, LOST, None,
                             path, complete, deleted_at)
        if inode is None:
            result.note = "only the deleted inode is left"
            return result
        result.source, result.mode = source, inode.mode & 0o7777
        result.size, result.modified_at = inode.size, inode.mtime
        if inode.flags & FL_ENCRYPT:
            result.note, result.unsupported = "encrypted", True
        if inode.flags & FL_INLINE_DATA:
            result.data = (inode.i_block + fs.inline_xattr(inode))[:inode.size]
        elif inode.type == stat.S_IFLNK and inode.size < 60 and not inode.flags & FL_EXTENTS:
            result.data = inode.i_block[:inode.size]
        result.map = fs.block_map(inode, self._old_reader(history))
        return result

    def scan(self):
        self._collect_inodes()
        self._walk_live()
        self._collect_old_folders()
        found = []
        for versions in self.histories.values():
            for history in versions.values():
                if history.is_live:
                    continue
                last = history.dead_seq if history.dead else \
                    (history.live[-1][0] if history.live else -1)
                found.append((last, self._build(history)))
        # The newest deletion is the likeliest owner of blocks two files share.
        found.sort(key=lambda f: (f[1].deleted_at or 0, f[0]), reverse=True)
        return in_order(self.fs.rate([item for _, item in found]))
