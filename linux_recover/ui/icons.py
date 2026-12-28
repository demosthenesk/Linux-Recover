# SPDX-License-Identifier: GPL-2.0-or-later
"""Original line icons (drawn for Linux Defender and Linux Recover — no third-party artwork)."""
from PySide6.QtCore import QByteArray, Qt, QSize
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

_S = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{c}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">{b}</svg>'

PATHS = {
    "dashboard": '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
    "settings": '<circle cx="12" cy="12" r="3.1"/><path d="M12 2.8v2.4M12 18.8v2.4M2.8 12h2.4M18.8 12h2.4M5.5 5.5l1.7 1.7M16.8 16.8l1.7 1.7M5.5 18.5l1.7-1.7M16.8 7.2l1.7-1.7"/>',
    "support": '<circle cx="12" cy="12" r="9"/><path d="M9.6 9.4a2.5 2.5 0 1 1 3.4 2.3c-.6.3-1 .8-1 1.5v.6"/><path d="M12 17h.01"/>',
    "system": '<rect x="3" y="4" width="18" height="12.5" rx="1.8"/><path d="M8.5 20.5h7M12 16.5v4"/><path d="m9 10.3 2 2 4-4"/>',
    "custom": '<path d="M3.5 6.5a2 2 0 0 1 2-2h4l2 2h7a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2Z"/><circle cx="11.5" cy="12.8" r="2.6"/><path d="m13.4 14.7 2.1 2.1"/>',
    "update": '<path d="M20 12a8 8 0 1 1-2.4-5.7"/><path d="M20 4v4.3h-4.3"/>',
    "external": '<path d="M14 4h6v6M20 4l-9 9"/><path d="M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>',
    "folder": '<path d="M3.5 6.5a2 2 0 0 1 2-2h4l2 2h7a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2Z"/>',
    "file": '<path d="M7 3.5h7l4 4V20a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4.5a1 1 0 0 1 1-1Z"/><path d="M14 3.5V8h4"/>',
    "trash": '<path d="M4.5 6.5h15M9.5 6.5V4h5v2.5M6.5 6.5l1 14h9l1-14"/>',
    "restore": '<path d="M4 12a8 8 0 1 0 2.4-5.7"/><path d="M4 4v4.3h4.3"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "close": '<path d="M6 6l12 12M18 6 6 18"/>',
    "stop": '<rect x="6" y="6" width="12" height="12" rx="1.5"/>',
    "info": '<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.8h.01"/>',
    "warning": '<path d="M12 3.5 21.5 20h-19Z"/><path d="M12 10v4.5M12 17.3h.01"/>',
    "critical": '<circle cx="12" cy="12" r="9"/><path d="m9 9 6 6M15 9l-6 6"/>',
    "check": '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
    "disk": '<rect x="3" y="13" width="18" height="7" rx="2"/><path d="M5.2 13 7.4 5.6A1.6 1.6 0 0 1 9 4.5h6a1.6 1.6 0 0 1 1.6 1.1L18.8 13"/><path d="M16.8 16.5h.01M13.5 16.5h.01"/>',
    "image": '<rect x="4" y="3.5" width="16" height="17" rx="2"/><circle cx="12" cy="11" r="4.2"/><circle cx="12" cy="11" r=".8"/><path d="M8 18h8"/>',
    "search": '<circle cx="10.8" cy="10.8" r="6.3"/><path d="m15.5 15.5 5 5"/>',
    "link": '<path d="M10 14a4 4 0 0 0 5.7 0l3-3A4 4 0 0 0 13 5.3l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>',
    "back": '<path d="M19 12H5M11 6l-6 6 6 6"/>',
}


def svg_icon(name: str, color: str = "#c9d1d9", size: int = 24) -> QIcon:
    return QIcon(svg_pixmap(name, color, size))


def svg_pixmap(name: str, color: str = "#c9d1d9", size: int = 24, scale: float = 2.0) -> QPixmap:
    data = _S.format(c=color, b=PATHS.get(name, PATHS["info"]))
    r = QSvgRenderer(QByteArray(data.encode()))
    px = QPixmap(QSize(int(size * scale), int(size * scale)))
    px.fill(Qt.transparent)
    p = QPainter(px)
    r.render(p)
    p.end()
    px.setDevicePixelRatio(scale)
    return px


APP_ICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256">
<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
<stop offset="0" stop-color="#2fd38a"/><stop offset="1" stop-color="#118a58"/></linearGradient></defs>
<rect x="16" y="16" width="224" height="224" rx="52" fill="url(#g)"/>
<g fill="none" stroke="#ffffff" stroke-linecap="round" stroke-linejoin="round">
<path d="M52 128a76 76 0 1 0 22-53" stroke-width="18"/><path d="M52 50v42h42" stroke-width="18"/></g>
<path d="M106 92h30l20 20v44a7 7 0 0 1-7 7h-43a7 7 0 0 1-7-7V99a7 7 0 0 1 7-7Z" fill="#ffffff"/>
<path d="M136 92v20h20" fill="none" stroke="#118a58" stroke-width="7" stroke-linejoin="round"/>
</svg>"""


def app_pixmap(size=96) -> QPixmap:
    r = QSvgRenderer(QByteArray(APP_ICON_SVG.encode()))
    px = QPixmap(size * 2, size * 2)
    px.fill(Qt.transparent)
    p = QPainter(px)
    p.setRenderHint(QPainter.Antialiasing)
    r.render(p)
    p.end()
    px.setDevicePixelRatio(2)
    return px


def app_icon() -> QIcon:
    icon = QIcon()
    for size in (16, 24, 32, 48, 64, 128):
        icon.addPixmap(app_pixmap(size))
    return icon
