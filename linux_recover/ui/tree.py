# SPDX-License-Identifier: GPL-2.0-or-later
"""The deleted files as a tree of folders with check boxes."""

import os
from datetime import datetime

from PySide6.QtCore import QAbstractItemModel, QModelIndex, Qt, Signal
from PySide6.QtGui import QColor, QIcon, QPainter, QPixmap

from ..cli import human_size
from .icons import svg_pixmap
from .style import color

COLUMNS = ("Name", "Size", "Deleted", "Condition")
ICON_WIDTH, ICON_HEIGHT = 25, 18
UNNAMED = "Files without a name"
UNPLACED = "Files from unknown folders"
CONDITION = {"good": "Good", "partial": "Partial", "lost": "Lost"}
CONDITION_COLOR = {"good": "accent", "partial": "warn", "lost": "risk"}


def printable(name):
    text = os.fsencode(name).decode("utf-8", "backslashreplace")
    return "".join(c if c.isprintable() else "\ufffd" for c in text)


def spaced_icon(name, shade):
    """An icon with some room on its left, to keep it off the check box."""
    room = QPixmap(2 * ICON_WIDTH, 2 * ICON_HEIGHT)
    room.fill(Qt.transparent)
    room.setDevicePixelRatio(2)
    painter = QPainter(room)
    painter.drawPixmap(ICON_WIDTH - ICON_HEIGHT, 0, svg_pixmap(name, shade, ICON_HEIGHT))
    painter.end()
    return QIcon(room)


class Node:
    __slots__ = ("name", "parent", "row", "children", "by_name", "item", "total", "checked")

    def __init__(self, name, parent):
        self.name, self.parent = name, parent
        self.row = len(parent.children) if parent else 0
        self.children, self.by_name = [], {}
        self.item = None
        self.total = self.checked = 0       # savable items here and below

    @property
    def is_folder(self):
        return bool(self.children) or (self.item is not None and self.item["type"] == "folder")

    @property
    def own(self):
        """1 if this item itself can be saved."""
        return int(self.item is not None and self.item["status"] != "lost")


def key_of(item):
    return item["inode"], item["generation"]


class DeletedModel(QAbstractItemModel):
    selectionChanged = Signal()

    def __init__(self, theme):
        super().__init__()
        self.theme = theme
        self.items = []
        self.when = "deleted_at"
        self.chosen = set()                 # keys of the checked items
        self.root = Node("", None)
        self._icons = {}

    # -- contents --------------------------------------------------------

    def load(self, items):
        self.items = items
        # Most filesystems do not say when a file was deleted.
        self.when = "deleted_at" if any(i["deleted_at"] for i in items) or not items \
            else "modified_at"
        self.chosen = set()
        self.filter("", "")

    def filter(self, text, status):
        """Show only items whose path has this text and that have this status."""
        text = text.casefold()
        self.beginResetModel()
        self.root = Node("", None)
        for item in self.items:
            if status and item["status"] != status:
                continue
            if text and text not in (item["path"] or "").casefold():
                continue
            self._insert(item)
        self._sort(self.root)
        self.endResetModel()
        self.selectionChanged.emit()

    def _insert(self, item):
        if item["path"] is None:
            parts = [UNNAMED, f"inode {item['inode']}"]
        else:
            parts = [p for p in item["path"].split("/") if p]
            if not item["path_complete"]:
                parts.insert(0, UNPLACED)
        node = self.root
        for part in parts:
            child = node.by_name.get(part)
            if child is None:
                child = node.by_name[part] = Node(part, node)
                node.children.append(child)
            node = child
        if node.item is not None:           # an older file with the same path
            parent = node.parent
            node = Node(f"{node.name}  (older, inode {item['inode']})", parent)
            parent.children.append(node)
        node.item = item

    def _sort(self, root):
        order, stack = [], [root]
        while stack:
            node = stack.pop()
            order.append(node)
            node.children.sort(key=lambda n: (not n.is_folder, n.name.casefold()))
            for row, child in enumerate(node.children):
                child.row = row
            stack.extend(node.children)
        for node in reversed(order):
            node.total = node.own + sum(c.total for c in node.children)
            node.checked = int(node.own and key_of(node.item) in self.chosen) + \
                sum(c.checked for c in node.children)

    # -- choosing --------------------------------------------------------

    def set_checked(self, node, on):
        stack = [node]
        before = node.checked
        while stack:
            n = stack.pop()
            n.checked = n.total if on else 0
            if n.own:
                (self.chosen.add if on else self.chosen.discard)(key_of(n.item))
            stack.extend(n.children)
        change, n = node.checked - before, node.parent
        while n:
            n.checked += change
            n = n.parent
        self._repaint(self.root)
        self.selectionChanged.emit()

    def _repaint(self, node):
        if node.children:
            top = self.createIndex(0, 0, node.children[0])
            end = self.createIndex(len(node.children) - 1, 0, node.children[-1])
            self.dataChanged.emit(top, end, [Qt.CheckStateRole])

    def check_all(self, on):
        self.set_checked(self.root, on)

    def chosen_items(self):
        return [i for i in self.items if key_of(i) in self.chosen]

    # -- Qt model --------------------------------------------------------

    def node(self, index):
        return index.internalPointer() if index.isValid() else self.root

    def index(self, row, column, parent=QModelIndex()):
        children = self.node(parent).children
        if 0 <= row < len(children) and 0 <= column < len(COLUMNS):
            return self.createIndex(row, column, children[row])
        return QModelIndex()

    def parent(self, index=None):
        node = self.node(index).parent
        if node is None or node is self.root:
            return QModelIndex()
        return self.createIndex(node.row, 0, node)

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.column() > 0 else len(self.node(parent).children)

    def columnCount(self, parent=QModelIndex()):
        return len(COLUMNS)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation == Qt.Horizontal and role == Qt.DisplayRole:
            return "Changed" if section == 2 and self.when == "modified_at" else COLUMNS[section]
        return None

    def flags(self, index):
        flags = Qt.ItemIsEnabled | Qt.ItemIsSelectable
        if index.column() == 0 and self.node(index).total:
            flags |= Qt.ItemIsUserCheckable
        return flags

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid():
            return None
        node, column = self.node(index), index.column()
        item = node.item
        if role == Qt.DisplayRole:
            if column == 0:
                return printable(node.name)
            if item is None:
                return None
            if column == 1:
                return None if item["type"] == "folder" or item["size"] is None else \
                    human_size(item["size"])
            if column == 2:
                when = item[self.when]
                return datetime.fromtimestamp(when).strftime("%d %b %Y, %H:%M") if when else None
            return CONDITION[item["status"]]
        if role == Qt.CheckStateRole and column == 0 and node.total:
            if not node.checked:
                return Qt.Unchecked
            return Qt.Checked if node.checked == node.total else Qt.PartiallyChecked
        if role == Qt.DecorationRole and column == 0:
            name = "folder" if node.is_folder else \
                "link" if item and item["type"] == "link" else "file"
            shade = color(self.theme(), "accent" if name == "folder" else "muted")
            if (name, shade) not in self._icons:
                self._icons[name, shade] = spaced_icon(name, shade)
            return self._icons[name, shade]
        if role == Qt.ForegroundRole and item is not None and column == 3:
            return QColor(color(self.theme(), CONDITION_COLOR[item["status"]]))
        if role == Qt.TextAlignmentRole and column == 1:
            return Qt.AlignRight | Qt.AlignVCenter
        if role == Qt.ToolTipRole and item is not None:
            lines = [printable(item["path"] or f"inode {item['inode']}")]
            if item["note"]:
                lines.append(item["note"])
            return "\n".join(lines)
        return None

    def setData(self, index, value, role=Qt.EditRole):
        if role != Qt.CheckStateRole or not self.node(index).total:
            return False
        node = self.node(index)
        self.set_checked(node, node.checked < node.total)
        self._refresh_around(node)
        return True

    def _refresh_around(self, node):
        stack = [node]
        while stack:                        # below, as far as rows can be visible
            n = stack.pop()
            self._repaint(n)
            stack.extend(c for c in n.children if c.children)
        while node.parent:                  # and above
            index = self.createIndex(node.row, 0, node)
            self.dataChanged.emit(index, index, [Qt.CheckStateRole])
            node = node.parent
