# SPDX-License-Identifier: GPL-2.0-or-later
"""The pages of the window."""

import os
import subprocess

from PySide6.QtCore import QSettings, QSize, Qt, QTimer, QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (QComboBox, QFileDialog, QFrame, QHBoxLayout, QHeaderView,
                               QInputDialog, QLineEdit, QMessageBox, QProgressBar,
                               QRadioButton, QScrollArea, QTreeView, QVBoxLayout, QWidget)

from .. import APP_NAME, VERSION
from ..cli import human_size
from ..disks import destinations, list_disks, new_folder
from ..formats import CHOICES, LSBLK_TYPES, NAMES
from ..targets import IMAGE_NAMES, check_not_source, kind_of
from .icons import app_pixmap
from .tree import ICON_HEIGHT, ICON_WIDTH, DeletedModel
from .widgets import IconLabel, Tile, Toggle, button, card, label, paint_icons, sep

IMAGE_FILTER = "Disk images (*.img *.dd *.raw *.image *.iso *.bin *.ext2 *.ext3 *.ext4);;All files (*)"
STAGES = {"inodes": "Reading deleted entries", "journal": "Reading the journal",
          "folders": "Reading folders", "saving": "Saving files",
          "maps": "Looking for old block lists", "types": "Searching free space by file type"}


class Page(QWidget):
    def __init__(self, title, theme, scrolls=True):
        super().__init__()
        self.theme = theme
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        body = QWidget()
        self.lay = QVBoxLayout(body)
        self.lay.setContentsMargins(32, 26, 32, 26)
        self.lay.setSpacing(16)
        self.title = label(title, "PageTitle")
        self.lay.addWidget(self.title)
        if scrolls:
            area = QScrollArea()
            area.setWidgetResizable(True)
            area.setFrameShape(QFrame.NoFrame)
            area.setWidget(body)
            outer.addWidget(area)
        else:
            outer.addWidget(body)

    def refresh(self):
        pass


class Row(QFrame):
    """One choice in a list: a radio button, two lines of text and an optional action."""

    def __init__(self, icon, title, detail, shade, enabled=True):
        super().__init__()
        self.setObjectName("Card2")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(14, 10, 14, 10)
        lay.setSpacing(12)
        self.radio = QRadioButton()
        self.radio.setAutoExclusive(False)
        self.radio.setEnabled(enabled)
        self.radio.setAccessibleName(title)
        lay.addWidget(self.radio)
        lay.addWidget(IconLabel(icon, shade, 24))
        text = QVBoxLayout()
        text.setSpacing(2)
        name = label(title)
        name.setStyleSheet("font-weight:600;")
        name.setTextFormat(Qt.PlainText)
        text.addWidget(name)
        self.detail = label(detail, wrap=True, muted=True)
        self.detail.setTextFormat(Qt.PlainText)
        self.detail.setTextInteractionFlags(Qt.NoTextInteraction)
        text.addWidget(self.detail)
        lay.addLayout(text, 1)
        self.end = lay
        if enabled:
            self.setCursor(Qt.PointingHandCursor)

    def mouseReleaseEvent(self, event):
        if self.radio.isEnabled() and event.button() == Qt.LeftButton:
            self.radio.click()
        super().mouseReleaseEvent(event)


class Choices(QWidget):
    """Rows of which one can be chosen, across several cards."""
    changed = Signal()

    def __init__(self):
        super().__init__()
        self.lay = QVBoxLayout(self)
        self.lay.setContentsMargins(0, 0, 0, 0)
        self.lay.setSpacing(16)
        self.rows, self.value = [], None

    def clear(self):
        self.rows, self.value = [], None
        while item := self.lay.takeAt(0):
            if item.widget():
                item.widget().deleteLater()

    def section(self, title):
        frame, lay = card(spacing=8)
        lay.addWidget(label(title, "H2"))
        self.lay.addWidget(frame)
        return lay

    def add(self, section, row, value=None, on_choose=None):
        self.rows.append(row)
        section.addWidget(row)

        def choose():
            result = on_choose() if on_choose else value
            if result:
                self.value = result
            for other in self.rows:
                other.radio.setChecked(other is row if result else other is self._current)
            if result:
                self._current = row
            self.changed.emit()
        row.radio.clicked.connect(choose)

    _current = None


def disk_title(disk):
    name = disk.label or disk.model or os.path.basename(disk.path)
    return f"{name}  ({human_size(disk.size)})"


# ------------------------------------------------------------------ Dashboard

class DashboardPage(Page):
    go = Signal(str)

    def __init__(self, theme):
        super().__init__("Dashboard", theme)
        hero, lay = card(layout="h", margins=26, spacing=24)
        icon = label()
        icon.setPixmap(app_pixmap(92))
        lay.addWidget(icon)
        text = QVBoxLayout()
        text.addStretch(1)
        head = label("Recover deleted files", "HeroGood")
        text.addWidget(head)
        text.addWidget(label(f"Finds deleted files and folders on {NAMES}. The disk you scan "
                             "is only ever read.", wrap=True, muted=True))
        text.addStretch(1)
        lay.addLayout(text, 1)
        self.lay.addWidget(hero)
        self.lay.addWidget(label("Quick actions", "H2"))
        row = QHBoxLayout()
        row.setSpacing(14)
        for key, icon, title, detail, action in (
                ("disk", "disk", "Scan a disk", "Look for deleted files on a real disk or "
                 "partition.", "Choose disk"),
                ("image", "image", "Scan a disk image", "Look inside an image file, such as "
                 "disk.img.", "Choose image")):
            tile = Tile(icon, title, detail, action)
            tile.clicked.connect(lambda k=key: self.go.emit(k))
            row.addWidget(tile, 1)
        self.lay.addLayout(row)
        self.lay.addWidget(label("If you have just lost files", "H2"))
        tips, lay = card(spacing=8)
        for tip in ("Stop using the disk now. Every new file can overwrite a deleted one.",
                    "Unmount it, or start the computer from a live USB if it is the system disk.",
                    "On an SSD, hurry: the system regularly tells the drive to erase deleted "
                    "data (TRIM), often once a week.",
                    "Save recovered files to a different disk."):
            line = QHBoxLayout()
            line.addWidget(IconLabel("check", "accent", 16), 0, Qt.AlignTop)
            line.addWidget(label(tip, wrap=True), 1)
            lay.addLayout(line)
        self.lay.addWidget(tips)
        self.lay.addStretch(1)


# --------------------------------------------------------------------- Source

class SourcePage(Page):
    scan = Signal(str, str, bool)       # path, type, needs root

    def __init__(self, theme):
        super().__init__("What do you want to scan?", theme)
        self.choices = Choices()
        self.lay.addWidget(self.choices)
        foot, lay = card(layout="h")
        text = QVBoxLayout()
        text.setSpacing(2)
        text.addWidget(label("Filesystem type"))
        text.addWidget(label("Detected for you. Choose it only if detection is wrong.",
                             muted=True))
        lay.addLayout(text, 1)
        self.type = QComboBox()
        self.type.addItem("Detect automatically", "auto")
        for name in CHOICES:
            self.type.addItem(name, name)
        self.type.setMinimumWidth(190)
        lay.addWidget(self.type)
        self.start = button("Scan", "Primary", icon="search", shade="accent_text",
                            on_click=self._start)
        lay.addWidget(self.start)
        self.lay.addWidget(foot)
        self.lay.addStretch(1)
        self.choices.changed.connect(self._sync)
        self.disks, self.image = [], None

    def refresh(self):
        self.choices.clear()
        try:
            self.disks = list_disks()
            problem = ""
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            self.disks, problem = [], f"The disks could not be listed: {e}"
        section = self.choices.section("Disks")
        shown = [d for d in self.disks if d.fstype in LSBLK_TYPES]
        for disk in shown:
            where = f"{disk.path}, {disk.fstype}{', SSD' if disk.ssd else ''}"
            if disk.label and disk.model:
                where += f", {disk.model}"
            if disk.can_scan:
                detail = where + (f"\nMounted read-only at {disk.mounts[0]}" if disk.mounts
                                  else "\nReady to scan")
            elif disk.is_system:
                detail = where + "\nThis system is running from it. Start from a live USB to " \
                                 "scan it."
            else:
                detail = where + f"\nIn use at {disk.writable[0]}. Unmount it to scan it."
            row = Row("disk", disk_title(disk), detail,
                      "accent" if disk.can_scan else "muted", disk.can_scan)
            if not disk.can_scan and not disk.is_system:
                row.end.addWidget(button("Unmount", on_click=lambda d=disk: self._unmount(d)))
            self.choices.add(section, row, disk)
        if not shown:
            section.addWidget(label(problem or "No disks that can be scanned were found.",
                                    wrap=True, muted=True))
        again = QHBoxLayout()
        again.addWidget(button("Look again", "Link", on_click=self.refresh))
        again.addStretch(1)
        section.addLayout(again)
        section = self.choices.section("Disk images")
        self.image_row = Row("image", "An image file", self.image or
                             "Choose a file such as disk.img", "accent")
        self.choices.add(section, self.image_row, on_choose=self._choose_image)
        paint_icons(self.choices, self.theme())
        self._sync()

    def _choose_image(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Choose a disk image",
            os.path.dirname(self.image) if self.image else os.path.expanduser("~"), IMAGE_FILTER)
        if path:
            self.use_image(path)
        return path or None

    def use_image(self, path):
        self.image = path
        self.image_row.detail.setText(f"{path}\n{human_size(os.path.getsize(path))}")

    def pick_image(self):
        """Open the file chooser straight away."""
        self.image_row.radio.click()

    def _unmount(self, disk):
        if QMessageBox.question(
                self, "Unmount disk", f"Unmount {disk_title(disk)} from {disk.writable[0]}?\n\n"
                "Programs that are using it will lose access until it is mounted again.",
                QMessageBox.Yes | QMessageBox.Cancel) != QMessageBox.Yes:
            return
        try:
            done = subprocess.run(["udisksctl", "unmount", "-b", disk.path],
                                  capture_output=True, text=True, timeout=90)
            problem = done.stderr.strip() if done.returncode else ""
        except (OSError, subprocess.SubprocessError) as e:
            problem = str(e)
        if problem:
            QMessageBox.warning(self, "Unmount disk", "The disk could not be unmounted. Close "
                                f"any program that is using it and try again.\n\n{problem}")
        self.refresh()

    def _sync(self):
        self.start.setEnabled(self.choices.value is not None)

    def _start(self):
        value = self.choices.value
        path = value if isinstance(value, str) else value.path
        self.scan.emit(path, self.type.currentData(), not os.access(path, os.R_OK))


# ------------------------------------------------------------------- Progress

class ProgressPage(Page):
    cancel = Signal()

    def __init__(self, theme):
        super().__init__("Scanning", theme)
        frame, lay = card(margins=26, spacing=14)
        self.stage = label("", "H2")
        self.bar = QProgressBar()
        self.bar.setFixedHeight(10)
        self.detail = label("", wrap=True, muted=True)
        lay.addWidget(self.stage)
        lay.addWidget(self.bar)
        lay.addWidget(self.detail)
        row = QHBoxLayout()
        self.stop = button("Cancel", "Danger", icon="stop", shade="risk", on_click=self._stop)
        row.addWidget(self.stop)
        row.addStretch(1)
        lay.addLayout(row)
        self.lay.addWidget(frame)
        self.lay.addStretch(1)

    def begin(self, title, detail):
        self.title.setText(title)
        self.stage.setText("Starting")
        self.detail.setText(detail)
        self.bar.setRange(0, 0)
        self.stop.setEnabled(True)

    def update_progress(self, stage, done, total):
        self.stage.setText(STAGES.get(stage, stage))
        self.bar.setRange(0, 1000)
        self.bar.setValue(min(1000, done * 1000 // max(total, 1)))

    def _stop(self):
        self.stop.setEnabled(False)
        self.stage.setText("Stopping")
        self.cancel.emit()


# -------------------------------------------------------------------- Results

class ResultsPage(Page):
    recover = Signal(list, bool)        # chosen items, also by type
    back = Signal()

    def __init__(self, theme):
        super().__init__("Deleted files", theme, scrolls=False)
        self.summary = label("", wrap=True, muted=True)
        self.lay.addWidget(self.summary)
        self.notice = label("", "Warn", wrap=True)
        self.notice.setTextFormat(Qt.PlainText)
        self.lay.addWidget(self.notice)
        bar = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search by name or folder")
        self.search.setClearButtonEnabled(True)
        self.condition = QComboBox()
        for text, value in (("All conditions", ""), ("Good", "good"), ("Partial", "partial"),
                            ("Lost", "lost")):
            self.condition.addItem(text, value)
        self.condition.setMinimumWidth(150)
        bar.addWidget(self.search, 1)
        bar.addWidget(self.condition)
        bar.addWidget(button("Select all", on_click=lambda: self.model.check_all(True)))
        bar.addWidget(button("Clear", on_click=lambda: self.model.check_all(False)))
        self.lay.addLayout(bar)
        self.model = DeletedModel(theme)
        self.view = QTreeView()
        self.view.setModel(self.model)
        self.view.setIconSize(QSize(ICON_WIDTH, ICON_HEIGHT))
        self.view.setUniformRowHeights(True)
        self.view.setAlternatingRowColors(True)
        header = self.view.header()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(0, QHeaderView.Stretch)
        for column, width in ((1, 100), (2, 160), (3, 100)):
            header.setSectionResizeMode(column, QHeaderView.Fixed)
            header.resizeSection(column, width)
        self.lay.addWidget(self.view, 1)
        deep, lay = card(layout="h", margins=14)
        text = QVBoxLayout()
        text.setSpacing(2)
        text.addWidget(label("Also search free space by file type"))
        self.deep_hint = label("", wrap=True, muted=True)
        text.addWidget(self.deep_hint)
        lay.addLayout(text, 1)
        self.by_type = Toggle()
        self.by_type.setAccessibleName("Also search free space by file type")
        self.by_type.toggled.connect(self._sync)
        lay.addWidget(self.by_type)
        self.lay.addWidget(deep)
        foot = QHBoxLayout()
        foot.addWidget(button("Scan something else", icon="back", on_click=self.back.emit))
        self.count = label("", muted=True)
        foot.addWidget(self.count, 1, Qt.AlignRight)
        self.next = button("Recover...", "Primary", icon="restore", shade="accent_text",
                           on_click=lambda: self.recover.emit(self.model.chosen_items(),
                                                              self.by_type.isChecked()))
        foot.addWidget(self.next)
        self.lay.addLayout(foot)
        self._delay = QTimer(self, singleShot=True, interval=250)
        self._delay.timeout.connect(self._filter)
        self.search.textChanged.connect(lambda _: self._delay.start())
        self.condition.currentIndexChanged.connect(self._filter)
        self.model.selectionChanged.connect(self._sync)

    def show_items(self, source, info, items, ssd):
        self.search.clear()
        self.condition.setCurrentIndex(0)
        counts = {s: sum(i["status"] == s for i in items) for s in ("good", "partial", "lost")}
        self.summary.setText(
            f"{len(items)} deleted files and folders on {source} ({info['type']}): "
            f"{counts['good']} good, {counts['partial']} partial, {counts['lost']} lost.")
        notes = [w[:1].upper() + w[1:] + "." for w in info["warnings"]]
        if ssd:
            notes.append("This disk is an SSD. Files marked good may already have been erased "
                         "by TRIM, so check them after recovery.")
        self.notice.setText("\n".join(notes))
        self.notice.setVisible(bool(notes))
        hopeless = bool(counts["lost"]) or not items
        self.deep_hint.setText(
            "Finds more than 100 types of photos, video, sound, documents, archives and other "
            "files whose location is lost, without their names. Slow on large disks.")
        self.by_type.setChecked(hopeless)
        self.model.load(items)
        self.model.check_all(True)
        self._expand()

    def _filter(self, *_):
        self._delay.stop()
        self.model.filter(self.search.text().strip(), self.condition.currentData())
        self._expand()

    def _expand(self):
        if len(self.model.items) <= 500 or self.search.text().strip():
            self.view.expandToDepth(3)
        else:
            self.view.expandToDepth(0)

    def _sync(self, *_):
        chosen = self.model.chosen_items()
        size = sum(i["size"] or 0 for i in chosen if i["type"] == "file")
        self.count.setText(f"{len(chosen)} selected, {human_size(size)}" if chosen
                           else "Nothing selected")
        self.next.setEnabled(bool(chosen) or self.by_type.isChecked())


# ---------------------------------------------------------------- Destination

class DestinationPage(Page):
    save = Signal(str)
    back = Signal()

    def __init__(self, theme):
        super().__init__("Where do you want to save?", theme)
        self.need = label("", wrap=True, muted=True)
        self.lay.addWidget(self.need)
        self.choices = Choices()
        self.lay.addWidget(self.choices)
        self.lay.addStretch(1)
        foot = QHBoxLayout()
        foot.addWidget(button("Back", icon="back", on_click=self.back.emit))
        foot.addStretch(1)
        self.start = button("Recover here", "Primary", icon="restore", shade="accent_text",
                            on_click=self._start)
        foot.addWidget(self.start)
        self.lay.addLayout(foot)
        self.choices.changed.connect(self._sync)
        self.source = None

    def open(self, source, items, by_type):
        self.source = source
        size = sum(i["size"] or 0 for i in items if i["type"] == "file")
        text = f"{len(items)} files and folders, {human_size(size)}" if items else ""
        if by_type:
            text += (", plus " if text else "") + "whatever the search by file type finds"
        self.need.setText(text[:1].upper() + text[1:] + ". They go into a new folder named "
                          "after the date and time, and nothing already there is changed.")
        self.refresh()

    def refresh(self):
        if self.source is None:
            return
        self.choices.clear()
        section = self.choices.section("Disks")
        try:
            options = destinations(list_disks(), self.source)
        except (OSError, ValueError, subprocess.SubprocessError):
            options = []
        for disk, folder, same_drive in options:
            detail = f"{human_size(disk.free)} free at {folder}" if folder else \
                f"{disk.path}, {disk.fstype}. Not mounted: it is mounted only while saving, " \
                "and asks for your password."
            if same_drive:
                detail += "\nAnother partition of the drive you scanned. A separate drive is safer."
            usable = folder is None or os.access(folder, os.W_OK)
            value = folder or disk.path
            if folder and not usable:
                home = os.path.expanduser("~")
                if folder == "/" and os.stat(home).st_dev == os.stat("/").st_dev:
                    value, usable = home, True
                    detail = f"{human_size(disk.free)} free. Saves in your home folder, {home}"
                else:
                    detail += "\nYou do not have permission to save at the top of this disk. " \
                              "Choose a folder on it instead."
            self.choices.add(section, Row("disk", disk_title(disk), detail,
                                          "accent" if usable else "muted", usable), value)
        if not options:
            section.addWidget(label("No other disk is ready.", muted=True))
        section = self.choices.section("Disk images")
        self.new_row = Row("plus", "Make a new disk image",
                           "Everything goes into one new ext4 image file", "accent")
        self.choices.add(section, self.new_row, on_choose=self._new_image)
        self.old_row = Row("image", "Use an existing disk image",
                           "Adds a folder inside it, and asks for your password",
                           "accent")
        self.choices.add(section, self.old_row, on_choose=self._old_image)
        section = self.choices.section("Folder")
        self.folder_row = Row("folder", "Choose a folder", "Any folder you can write to",
                              "accent")
        self.choices.add(section, self.folder_row, on_choose=self._folder)
        paint_icons(self.choices, self.theme())
        self._sync()

    def _new_image(self):
        path, _ = QFileDialog.getSaveFileName(
            self, "Name of the new disk image", os.path.expanduser("~/recovered.img"),
            "Disk images (*.img)", options=QFileDialog.DontConfirmOverwrite)
        if not path:
            return None
        if not path.lower().endswith(IMAGE_NAMES):
            path += ".img"
        if os.path.exists(path):
            QMessageBox.warning(self, "New disk image", "That file already exists. Choose "
                                "another name, or use it as an existing disk image.")
            return None
        self.new_row.detail.setText(path)
        return path

    def _old_image(self):
        path, _ = QFileDialog.getOpenFileName(self, "Choose a disk image to save into",
                                              os.path.expanduser("~"), IMAGE_FILTER)
        if path:
            self.old_row.detail.setText(path)
        return path or None

    def _folder(self):
        path = QFileDialog.getExistingDirectory(self, "Choose a folder", os.path.expanduser("~"))
        if path:
            self.folder_row.detail.setText(path)
        return path or None

    def _sync(self):
        self.start.setEnabled(self.choices.value is not None)

    def _start(self):
        path = self.choices.value
        try:
            check_not_source(path, self.source)
        except (RuntimeError, OSError) as e:
            text = str(e)
            QMessageBox.warning(self, "Destination", text[:1].upper() + text[1:] + ".")
            return
        self.save.emit(new_folder(path) if kind_of(path) == "folder" else path)


# ----------------------------------------------------------------------- Done

class DonePage(Page):
    again = Signal()
    results = Signal()

    def __init__(self, theme):
        super().__init__("Recovery finished", theme)
        frame, lay = card(margins=26, spacing=10)
        self.head = label("", "Hero", wrap=True)
        self.where = label("", wrap=True, muted=True)
        self.where.setTextFormat(Qt.PlainText)
        self.lines = label("", wrap=True)
        self.lines.setTextFormat(Qt.PlainText)
        lay.addWidget(self.head)
        lay.addWidget(self.where)
        lay.addWidget(sep())
        lay.addWidget(self.lines)
        self.lay.addWidget(frame)
        row = QHBoxLayout()
        self.open = button("Open folder", "Primary", icon="folder", shade="accent_text",
                           on_click=self._open)
        row.addWidget(self.open)
        row.addWidget(button("Back to the list", on_click=self.results.emit))
        row.addWidget(button("Scan something else", on_click=self.again.emit))
        row.addStretch(1)
        self.lay.addLayout(row)
        self.lay.addStretch(1)
        self.folder = None

    def show_result(self, result):
        total = result["saved"] + result["by_type"]
        self.head.setText(f"{total} files and folders recovered" if total
                          else "Nothing could be recovered")
        self.head.setObjectName("HeroGood" if total else "HeroWarn")
        self.head.setStyleSheet("")         # makes Qt apply the new name
        self.head.style().unpolish(self.head)
        self.head.style().polish(self.head)
        self.where.setText(f"Saved to {result['shown']}")
        lines = []
        if result["saved"]:
            lines.append(f"{result['saved']} with their names, in the folder \"recovered\".")
        if result["partial"]:
            lines.append(f"{result['partial']} of those have missing pieces, and are in "
                         "\"partial\".")
        if result["by_type"]:
            lines.append(f"{result['by_type']} found by file type, in \"by type\". "
                         f"{result['verified']} of them were checked to the end; look through "
                         "the others.")
        for name, reason in result["failed"][:10]:
            lines.append(f"Not saved: {name}: {reason}")
        if len(result["failed"]) > 10:
            lines.append(f"{len(result['failed']) - 10} more could not be saved. "
                         "See report.json.")
        lines.append("Open a few files to check them before you use the old disk again.")
        self.lines.setText("\n".join(lines))
        self.folder = result["folder"]
        self.open.setVisible(bool(self.folder))

    def _open(self):
        QDesktopServices.openUrl(QUrl.fromLocalFile(self.folder))


# ------------------------------------------------------- Settings and support

class SettingsPage(Page):
    themeChanged = Signal(str)

    def __init__(self, theme):
        super().__init__("Settings", theme)
        frame, lay = card(layout="h")
        text = QVBoxLayout()
        text.setSpacing(2)
        text.addWidget(label("Dark theme"))
        text.addWidget(label("Turn off for a light window.", muted=True))
        lay.addLayout(text, 1)
        self.dark = Toggle(theme() == "dark")
        self.dark.setAccessibleName("Dark theme")
        self.dark.toggled.connect(lambda on: self.themeChanged.emit("dark" if on else "light"))
        lay.addWidget(self.dark)
        self.lay.addWidget(frame)
        self.lay.addStretch(1)


class SupportPage(Page):
    def __init__(self, theme):
        super().__init__("Support", theme)
        for title, lines in (
            ("What the conditions mean", (
                "Good: every part of the file was found and is not in use by another file.",
                "Partial: some parts were reused or could not be found.",
                "Lost: the deletion is recorded, but not where the contents were. Try the search "
                "by file type.",
                "Good is not a promise. Parts can have been overwritten and then freed again.")),
            ("Why some files have no name", (
                "On ext2, ext3 and ext4, Linux wipes names and locations when it deletes a file. "
                "Older copies often stay in the journal of ext3 and ext4 until newer activity "
                "replaces them. ext2 has no journal, so there the search by file type is usually "
                "the only way.",
                "On NTFS, Windows keeps the names of deleted files, but the Linux driver ntfs3 "
                "erases them. The contents can still be recovered.")),
            ("Why some files on FAT are partial", (
                "FAT forgets where a deleted file continues. The app takes it to be in one piece. "
                "If other files are in the way, it says so.",)),
            ("Why the app asks for a password", (
                "Reading a disk directly needs administrator rights. Only the scanner gets them, "
                "never this window, and disk images do not need them.",)),
            (f"{APP_NAME} {VERSION}", (
                "Free software under the GNU General Public License, version 2 or later. "
                "It comes with no warranty.",))):
            frame, lay = card(spacing=8)
            lay.addWidget(label(title, "H2"))
            for line in lines:
                lay.addWidget(label(line, wrap=True, muted=True))
            self.lay.addWidget(frame)
        self.lay.addStretch(1)


def choose_partition(parent, choices):
    """Ask which partition of a whole disk to scan. Returns its offset or None."""
    names = [f"{n}. {c['label'] or 'No label'}, {c['type']}, {human_size(c['size'])}"
             for n, c in enumerate(choices, 1)]
    name, ok = QInputDialog.getItem(parent, "Choose a partition",
                                    "This disk has several partitions. Scan which one?",
                                    names, 0, False)
    return choices[names.index(name)]["offset"] if ok else None


def settings():
    return QSettings("linux-recover", "linux-recover")
