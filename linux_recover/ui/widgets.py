# SPDX-License-Identifier: GPL-2.0-or-later
"""Reusable widgets: toggle switch, cards, tiles."""
from PySide6.QtCore import Property, QEasingCurve, QPropertyAnimation, QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import (QAbstractButton, QFrame, QHBoxLayout, QLabel, QPushButton,
                               QSizePolicy, QVBoxLayout)

from .icons import svg_icon, svg_pixmap
from .style import color


class Toggle(QAbstractButton):
    def __init__(self, checked=False, parent=None, on="#2fd38a", off="#5b6672"):
        super().__init__(parent)
        self.setCheckable(True)
        self.setChecked(checked)
        self.setCursor(Qt.PointingHandCursor)
        self._on, self._off = QColor(on), QColor(off)
        self._pos = 1.0 if checked else 0.0
        self._anim = QPropertyAnimation(self, b"knob", self)
        self._anim.setDuration(140)
        self._anim.setEasingCurve(QEasingCurve.OutCubic)
        self.toggled.connect(self._animate)

    def sizeHint(self):
        return QSize(44, 24)

    def _animate(self, c):
        self._anim.stop()
        self._anim.setEndValue(1.0 if c else 0.0)
        self._anim.start()

    def _get(self):
        return self._pos

    def _set(self, v):
        self._pos = v
        self.update()

    # NB: must not be called "pos" — that would shadow QWidget.pos and move the widget
    knob = Property(float, _get, _set)

    def set_colors(self, on, off):
        self._on, self._off = QColor(on), QColor(off)
        self.update()

    def paintEvent(self, _):
        # When no animation runs, draw from the real checked state: setChecked() with blocked
        # signals (programmatic sync) must still move the knob.
        if self._anim.state() != QPropertyAnimation.Running:
            self._pos = 1.0 if self.isChecked() else 0.0
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        r = QRectF(1, 1, self.width() - 2, self.height() - 2)
        c = QColor(self._off)
        on = self._on
        c.setRedF(c.redF() + (on.redF() - c.redF()) * self._pos)
        c.setGreenF(c.greenF() + (on.greenF() - c.greenF()) * self._pos)
        c.setBlueF(c.blueF() + (on.blueF() - c.blueF()) * self._pos)
        if not self.isEnabled():
            c.setAlphaF(0.45)
        p.setPen(Qt.NoPen)
        p.setBrush(c)
        p.drawRoundedRect(r, r.height() / 2, r.height() / 2)
        d = r.height() - 6
        x = r.x() + 3 + (r.width() - d - 6) * self._pos
        p.setBrush(QColor("#ffffff"))
        p.drawEllipse(QRectF(x, r.y() + 3, d, d))


def label(text="", obj=None, wrap=False, muted=False):
    l = QLabel(text)
    if obj:
        l.setObjectName(obj)
    if muted:
        l.setProperty("muted", True)
    l.setWordWrap(wrap)
    l.setTextInteractionFlags(Qt.TextSelectableByMouse if wrap else Qt.NoTextInteraction)
    return l


def card(obj="Card", margins=18, spacing=10, layout="v"):
    f = QFrame()
    f.setObjectName(obj)
    lay = QVBoxLayout(f) if layout == "v" else QHBoxLayout(f)
    lay.setContentsMargins(margins, margins, margins, margins)
    lay.setSpacing(spacing)
    return f, lay


def sep():
    f = QFrame()
    f.setObjectName("Sep")
    return f


def button(text, kind=None, icon=None, shade="text", on_click=None):
    b = QPushButton(text)
    if kind:
        b.setObjectName(kind)
    if icon:
        b.setProperty("themeIcon", (icon, shade))      # drawn by paint_icons
    b.setCursor(Qt.PointingHandCursor)
    if on_click:
        # QPushButton.clicked passes a "checked" bool; never forward it, so handlers with default
        # arguments (lambda k=kind: …) keep their defaults.
        b.clicked.connect(lambda _checked=False: on_click())
    return b


class IconLabel(QLabel):
    def __init__(self, name, shade, size=28):
        super().__init__()
        self.setProperty("themeIcon", (name, shade, size))
        self.setFixedSize(size + 4, size + 4)
        self.setAlignment(Qt.AlignCenter)


def paint_icons(widget, theme):
    """Draw the icons of this widget and all inside it in the theme's colours."""
    for w in (*widget.findChildren(QPushButton), *widget.findChildren(IconLabel)):
        icon = w.property("themeIcon")
        if not isinstance(icon, (tuple, list)):
            continue
        if isinstance(w, IconLabel):
            w.setPixmap(svg_pixmap(icon[0], color(theme, icon[1]), icon[2]))
        else:
            w.setIcon(svg_icon(icon[0], color(theme, icon[1])))


class Tile(QFrame):
    """Clickable feature tile."""
    clicked = Signal()

    def __init__(self, icon, title, desc, action_text="Open", shade="accent"):
        super().__init__()
        self.setObjectName("Tile")
        self.setCursor(Qt.PointingHandCursor)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 18, 18, 16)
        lay.setSpacing(8)
        top = QHBoxLayout()
        top.addWidget(IconLabel(icon, shade, 26))
        top.addStretch(1)
        lay.addLayout(top)
        t = label(title, "H2")
        lay.addWidget(t)
        d = label(desc, wrap=True, muted=True)
        d.setTextInteractionFlags(Qt.NoTextInteraction)
        lay.addWidget(d)
        lay.addStretch(1)
        self.reason = label("", wrap=True)
        self.reason.setStyleSheet("color:#ffc24b; font-size:9pt;")
        self.reason.setTextInteractionFlags(Qt.NoTextInteraction)
        self.reason.hide()
        lay.addWidget(self.reason)
        self.action = button(action_text, on_click=self.clicked.emit)
        self.action.setSizePolicy(QSizePolicy.Maximum, QSizePolicy.Fixed)
        lay.addWidget(self.action)
        self.setMinimumHeight(170)
        self._available = True

    def set_available(self, available: bool, reason: str = ""):
        """The whole tile and its button are enabled or disabled together; the reason is shown on the tile."""
        self._available = available
        self.action.setEnabled(available)
        self.setCursor(Qt.PointingHandCursor if available else Qt.ArrowCursor)
        self.setToolTip("" if available else reason)
        self.reason.setText(reason)
        self.reason.setVisible(not available and bool(reason))

    def mouseReleaseEvent(self, e):
        if e.button() == Qt.LeftButton and self._available and self.rect().contains(e.position().toPoint()):
            self.clicked.emit()
        super().mouseReleaseEvent(e)
