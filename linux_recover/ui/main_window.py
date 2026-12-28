# SPDX-License-Identifier: GPL-2.0-or-later
"""The window: sidebar, pages, and the steps from scan to recovery."""

import os

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QHBoxLayout, QMainWindow, QMessageBox, QPushButton,
                               QStackedWidget, QVBoxLayout, QWidget)

from .. import APP_NAME, VERSION
from ..targets import needs_root
from .client import WorkerClient
from .icons import app_icon, app_pixmap, svg_icon
from .pages import (DashboardPage, DestinationPage, DonePage, ProgressPage, ResultsPage,
                    SettingsPage, SourcePage, SupportPage, choose_partition, settings)
from .style import color, stylesheet
from .widgets import label, paint_icons

NAV = (("dashboard", "Dashboard", "dashboard"), ("recover", "Recover files", "restore"),
       ("settings", "Settings", "settings"), ("support", "Support", "support"))


class MainWindow(QMainWindow):
    def __init__(self, app):
        super().__init__()
        self.app = app
        self.settings = settings()
        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(app_icon())
        self.resize(1180, 780)
        self.setMinimumSize(900, 600)
        self.step = "source"            # where "Recover files" is now
        self.request = None             # the scan that is running or shown
        self.items, self.info = [], None
        self.saving = None              # the recovery that is running
        self.client = WorkerClient(self)
        self.client.event.connect(self._event)
        self.client.stopped.connect(self._stopped)
        self._build()
        self.apply_theme(self.theme())
        self.go("dashboard")

    def theme(self):
        return "light" if self.settings.value("theme") == "light" else "dark"

    def _build(self):
        body = QWidget()
        row = QHBoxLayout(body)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(0)
        side = QWidget()
        side.setObjectName("Sidebar")
        side.setFixedWidth(232)
        lay = QVBoxLayout(side)
        lay.setContentsMargins(14, 18, 14, 14)
        lay.setSpacing(4)
        brand = QHBoxLayout()
        icon = label()
        icon.setPixmap(app_pixmap(34))
        brand.addWidget(icon)
        names = QVBoxLayout()
        names.setSpacing(0)
        names.addWidget(label(APP_NAME, "Brand"))
        names.addWidget(label("Undelete files and folders", "BrandSub"))
        brand.addLayout(names, 1)
        lay.addLayout(brand)
        lay.addSpacing(20)
        self.nav = {}
        for key, text, icon in NAV:
            b = QPushButton("   " + text)
            b.setObjectName("Nav")
            b.setCheckable(True)
            b.setCursor(Qt.PointingHandCursor)
            b.clicked.connect(lambda _=False, k=key: self.go(k))
            lay.addWidget(b)
            self.nav[key] = b, icon
        lay.addStretch(1)
        lay.addWidget(label(f"Version {VERSION}", "BrandSub"))
        row.addWidget(side)
        self.stack = QStackedWidget()
        self.stack.setObjectName("Content")
        row.addWidget(self.stack, 1)
        self.setCentralWidget(body)
        self.pages = {
            "dashboard": DashboardPage(self.theme), "source": SourcePage(self.theme),
            "progress": ProgressPage(self.theme), "results": ResultsPage(self.theme),
            "destination": DestinationPage(self.theme), "done": DonePage(self.theme),
            "settings": SettingsPage(self.theme), "support": SupportPage(self.theme)}
        for page in self.pages.values():
            self.stack.addWidget(page)
        p = self.pages
        p["dashboard"].go.connect(self._quick)
        p["source"].scan.connect(self.scan)
        p["progress"].cancel.connect(lambda: self.client.send("cancel"))
        p["results"].back.connect(lambda: self.show_step("source"))
        p["results"].recover.connect(self._choose_destination)
        p["destination"].back.connect(lambda: self.show_step("results"))
        p["destination"].save.connect(self.save)
        p["done"].again.connect(lambda: self.show_step("source"))
        p["done"].results.connect(lambda: self.show_step("results"))
        p["settings"].themeChanged.connect(self._theme_changed)

    # -- moving around ---------------------------------------------------

    def go(self, key):
        page = self.pages[self.step if key == "recover" else key]
        for name, (b, icon) in self.nav.items():
            b.setChecked(name == key)
            b.setIcon(svg_icon(icon, color(self.theme(),
                                           "accent" if name == key else "muted")))
        self.current = key
        if page is not self.stack.currentWidget():
            self.stack.setCurrentWidget(page)
            if page is self.pages["source"]:
                page.refresh()

    def show_step(self, step):
        self.step = step
        if step == "source":
            self.pages["source"].refresh()
        self.go("recover")

    @property
    def busy(self):
        return self.step == "progress"

    def _quick(self, kind):
        if self.busy:
            self.go("recover")
            return
        self.show_step("source")
        if kind == "image":
            self.pages["source"].pick_image()

    def _theme_changed(self, name):
        self.settings.setValue("theme", name)
        self.apply_theme(name)
        self.go(self.current)

    def apply_theme(self, name):
        self.app.setStyleSheet(stylesheet(name))
        paint_icons(self, name)

    # -- scanning --------------------------------------------------------

    def scan(self, source, kind, root, offset=None):
        self.request = {"source": source, "type": kind, "offset": offset}
        self.items, self.saving = [], None
        self.pages["progress"].begin("Scanning", source)
        self.show_step("progress")
        self.client.start(root)
        self.client.send("scan", **self.request)

    def _choose_destination(self, items, by_type):
        self.chosen, self.by_type = items, by_type
        self.pages["destination"].open(self.request["source"], items, by_type)
        self.show_step("destination")

    def save(self, target):
        self.saving = {"keys": [[i["inode"], i["generation"]] for i in self.chosen],
                       "by_type": self.by_type, "target": target}
        self.pages["progress"].begin("Recovering", f"Saving to {target}")
        self.show_step("progress")
        if needs_root(target) and not self.client.root and os.geteuid() != 0 \
                or not self.client.running:
            # A new scanner has to read the source again before it can save.
            self.client.start(needs_root(target) or self.client.root
                              or not os.access(self.request["source"], os.R_OK))
            self.items = []
            self.client.send("scan", **self.request)
        else:
            self._send_saving()

    def _send_saving(self):
        self.client.send("recover", **self.saving)

    # -- events from the scanner -----------------------------------------

    def _event(self, event):
        kind = event.pop("event")
        if kind == "progress":
            self.pages["progress"].update_progress(**event)
        elif kind == "items":
            self.items += event["items"]
        elif kind == "partitions":
            offset = choose_partition(self, event["choices"])
            if offset is None:
                self.show_step("source")
            else:
                self.request["offset"] = offset
                self.client.send("scan", **self.request)
        elif kind == "scanned":
            self.info = event
            self.request["offset"] = event["offset"]
            if self.saving:
                self._send_saving()
                return
            disks = self.pages["source"].disks
            source = self.request["source"]
            self.pages["results"].show_items(
                source, event, self.items, any(d.ssd for d in disks if d.path == source))
            self.show_step("results")
        elif kind == "recovered":
            self.saving = None
            self.pages["done"].show_result(event)
            self.show_step("done")
        elif kind == "cancelled":
            self._leave_progress()
        elif kind == "error":
            message = event["message"]
            self._leave_progress()
            QMessageBox.warning(self, APP_NAME, message[:1].upper() + message[1:])

    def _leave_progress(self):
        if self.saving:
            self.saving = None
            self.show_step("destination")
        else:
            self.show_step("source")

    def _stopped(self, reason):
        if self.busy:
            self._leave_progress()
            QMessageBox.warning(self, APP_NAME, reason)

    def closeEvent(self, event):
        if self.busy and QMessageBox.question(
                self, APP_NAME, "Stop what is running and close?",
                QMessageBox.Yes | QMessageBox.Cancel) != QMessageBox.Yes:
            event.ignore()
            return
        self.client.close()
        event.accept()
