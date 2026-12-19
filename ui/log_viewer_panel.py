"""
Log Viewer Panel — OSINT Profiler v2.0
Floating tool dialog that tail-reads log files with color coding.
"""

from __future__ import annotations

import re
import sys
from datetime import date, timedelta
from pathlib import Path

import qtawesome as qta
from PyQt6.QtCore import QSize, Qt, QTimer
from PyQt6.QtGui import QColor, QCursor, QFont, QTextCharFormat, QTextCursor
from PyQt6.QtWidgets import (
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSizePolicy,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

# ── Palette ──────────────────────────────────────────────────────────────────
BG = "#E0DCD1"
PANEL = "#7B68AE"
CARD = "#F5F4F0"
SURFACE = "#97A396"
ORANGE = "#C58C5A"
RED = "#A04848"
AMBER = "#E0AC73"
INDIGO = "#BFAEDF"
T1 = "#2A2A2A"
T3 = "#606060"
BORDER = "#C5C0B5"


def _lighter(hex_color: str, factor: float = 0.35) -> str:
    h = hex_color.lstrip("#")
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    r = min(255, int(r + (255 - r) * factor))
    g = min(255, int(g + (255 - g) * factor))
    b = min(255, int(b + (255 - b) * factor))
    return f"#{r:02X}{g:02X}{b:02X}"


def _darker(hex_color: str, factor: float = 0.30) -> str:
    h = hex_color.lstrip("#")
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    r = max(0, int(r * (1 - factor)))
    g = max(0, int(g * (1 - factor)))
    b = max(0, int(b * (1 - factor)))
    return f"#{r:02X}{g:02X}{b:02X}"


def _set_titlebar_color(widget, hex_color: str = PANEL):
    if sys.platform != "win32":
        return
    try:
        import ctypes

        hwnd = int(widget.winId())
        color_ref = (
            int(hex_color[1:3], 16)
            | (int(hex_color[3:5], 16) << 8)
            | (int(hex_color[5:7], 16) << 16)
        )
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            hwnd, 35, ctypes.byref(ctypes.c_int(color_ref)), ctypes.sizeof(ctypes.c_int)
        )
    except Exception:
        pass


LOG_DIR = Path("logs")

_LINE_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) - \S+ - "
    r"(DEBUG|INFO|WARNING|ERROR|CRITICAL) - \S+ - (.+)$"
)

_LEVEL_COLORS = {
    "DEBUG": "#909090",
    "INFO": T1,
    "WARNING": AMBER,
    "ERROR": RED,
    "CRITICAL": "#7B1010",
}

_BTN_FILTER = f"""
QPushButton {{
    background: {CARD}; color: {T1}; font-weight: 900; font-size: 12px;
    border-top: 2px solid #FFFFFF; border-left: 2px solid #F8F8F6;
    border-bottom: 2px solid {_darker(BORDER, 0.42)}; border-right: 2px solid {_darker(BORDER, 0.36)};
    border-radius: 6px; padding: 4px 10px;
}}
QPushButton:hover {{ background: {INDIGO}; }}
QPushButton:checked {{
    background: {PANEL}; color: #FFFFFF;
    border-top: 2px solid {_lighter(PANEL, 0.35)};
    border-bottom: 2px solid {_darker(PANEL, 0.35)};
}}
"""


class LogViewerPanel(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent, Qt.WindowType.Tool)
        self.setWindowTitle("Application Logs")
        self.resize(820, 420)
        self.setMinimumSize(600, 300)
        self.setStyleSheet(
            f"background: {BG}; color: {T1}; font-family: 'Segoe UI', 'Consolas', monospace;"
        )

        self._last_pos = 0
        self._last_size = 0
        self._auto_scroll = True
        self._active_level = "ALL"
        self._all_entries: list[tuple[str, str, str]] = []  # (time, level, msg)

        root = QVBoxLayout(self)
        root.setContentsMargins(12, 10, 12, 10)
        root.setSpacing(6)

        # ── Header ───────────────────────────────────────────────────────
        hdr_row = QHBoxLayout()
        hdr_lbl = QLabel("APPLICATION LOGS")
        hdr_lbl.setStyleSheet(
            f"color: {T1}; font-size: 14px; font-weight: 900; letter-spacing: 2px;"
        )
        hdr_row.addWidget(hdr_lbl)
        hdr_row.addStretch()

        for lvl in ["ALL", "DEBUG", "INFO", "WARN", "ERROR"]:
            btn = QPushButton(lvl)
            btn.setCheckable(True)
            btn.setChecked(lvl == "ALL")
            btn.setStyleSheet(_BTN_FILTER)
            btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
            btn.clicked.connect(lambda _, l=lvl: self._set_filter(l))
            hdr_row.addWidget(btn)
            setattr(self, f"_fb_{lvl}", btn)

        # Refresh
        ref_btn = QPushButton()
        ref_btn.setIcon(qta.icon("fa5s.sync-alt", color=T3))
        ref_btn.setFixedSize(30, 26)
        ref_btn.setStyleSheet(f"""
            QPushButton {{
                background: {CARD};
                border-top: 2px solid #FFFFFF; border-left: 2px solid #F8F8F6;
                border-bottom: 2px solid {_darker(BORDER, 0.42)}; border-right: 2px solid {_darker(BORDER, 0.36)};
                border-radius: 6px;
            }}
            QPushButton:hover {{ background: {INDIGO}; }}
            QPushButton:pressed {{
                border-top: 2px solid {_darker(BORDER, 0.42)}; border-left: 2px solid {_darker(BORDER, 0.36)};
                border-bottom: 2px solid #FFFFFF; border-right: 2px solid #F8F8F6;
            }}
        """)
        ref_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        ref_btn.setToolTip("Refresh now")
        ref_btn.clicked.connect(self._tick)
        hdr_row.addWidget(ref_btn)

        root.addLayout(hdr_row)

        # Separator
        sep = QFrame()
        sep.setFrameShape(QFrame.Shape.HLine)
        sep.setStyleSheet(f"color: {BORDER};")
        root.addWidget(sep)

        # ── Log display ──────────────────────────────────────────────────
        self._text = QTextEdit()
        self._text.setReadOnly(True)
        self._text.setStyleSheet(f"""
            QTextEdit {{
                background: {CARD}; color: {T1};
                border-top: 2px solid {_darker(BORDER, 0.25)};
                border-left: 2px solid {_darker(BORDER, 0.20)};
                border-bottom: 2px solid {_lighter(BORDER, 0.25)};
                border-right: 2px solid {_lighter(BORDER, 0.20)};
                border-radius: 6px; padding: 6px;
                font-family: Consolas; font-size: 12px;
            }}
        """)
        self._text.verticalScrollBar().valueChanged.connect(self._on_scroll)
        root.addWidget(self._text, stretch=1)

        # ── Bottom bar ───────────────────────────────────────────────────
        bot_row = QHBoxLayout()

        self._date_combo = QComboBox()
        self._date_combo.setStyleSheet(f"""
            QComboBox {{
                background: {CARD}; color: {T1};
                border: 2px solid {BORDER}; border-radius: 6px;
                padding: 4px 10px; font-size: 12px; font-weight: 900;
            }}
            QComboBox::drop-down {{ border: none; }}
            QComboBox QAbstractItemView {{
                background: {CARD}; color: {T1}; border: 1px solid {BORDER};
                selection-background-color: {INDIGO};
            }}
        """)
        self._date_combo.currentIndexChanged.connect(self._on_date_change)
        bot_row.addWidget(self._date_combo)
        bot_row.addSpacing(8)

        # Search
        self._search = QLineEdit()
        self._search.setPlaceholderText("Search logs...")
        self._search.setStyleSheet(f"""
            QLineEdit {{
                background: {CARD}; color: {T1};
                border: 2px solid {BORDER}; border-radius: 6px;
                padding: 4px 10px; font-size: 12px; font-weight: 900;
            }}
        """)
        self._search.textChanged.connect(self._apply_filter)
        bot_row.addWidget(self._search, stretch=1)
        bot_row.addSpacing(8)

        # Auto-scroll toggle
        self._scroll_btn = QPushButton("  Auto-scroll: ON")
        self._scroll_btn.setIcon(qta.icon("fa5s.arrow-down", color=T1))
        self._scroll_btn.setCheckable(True)
        self._scroll_btn.setChecked(True)
        self._scroll_btn.setStyleSheet(_BTN_FILTER)
        self._scroll_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._scroll_btn.clicked.connect(self._toggle_auto_scroll)
        bot_row.addWidget(self._scroll_btn)
        bot_row.addSpacing(6)

        # Open folder
        open_btn = QPushButton("  Open Folder")
        open_btn.setIcon(qta.icon("fa5s.folder-open", color=T3))
        open_btn.setStyleSheet(_BTN_FILTER)
        open_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        open_btn.clicked.connect(self._open_folder)
        bot_row.addWidget(open_btn)

        root.addLayout(bot_row)

        # Timer
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(5000)

        # Initial load
        self._populate_dates()
        self._full_reload()

    # ── Date management ──────────────────────────────────────────────────

    def _populate_dates(self):
        self._date_combo.blockSignals(True)
        self._date_combo.clear()
        LOG_DIR.mkdir(exist_ok=True)
        files = sorted(LOG_DIR.glob("osint_*.log"), reverse=True)
        today = date.today()
        for f in files:
            stem = f.stem  # osint_YYYYMMDD
            try:
                d = date(int(stem[6:10]), int(stem[10:12]), int(stem[12:14]))
            except (ValueError, IndexError):
                continue
            if d == today:
                label = f"Today ({d.strftime('%b %d')})"
            elif d == today - timedelta(days=1):
                label = f"Yesterday ({d.strftime('%b %d')})"
            else:
                label = d.strftime("%b %d")
            self._date_combo.addItem(label, str(f))

        if self._date_combo.count() == 0:
            self._date_combo.addItem("No logs found", "")
        self._date_combo.blockSignals(False)

    def _on_date_change(self, idx: int):
        self._last_pos = 0
        self._last_size = 0
        self._all_entries.clear()
        self._text.clear()
        self._full_reload()

    def _current_log_path(self) -> Path | None:
        data = self._date_combo.currentData()
        if data:
            return Path(data)
        return None

    # ── Reading ──────────────────────────────────────────────────────────

    def _full_reload(self):
        self._last_pos = 0
        self._last_size = 0
        self._tick()

    def _tick(self):
        path = self._current_log_path()
        if path is None or not path.exists():
            return
        try:
            size = path.stat().st_size
        except OSError:
            return
        if size == self._last_size:
            return

        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                f.seek(self._last_pos)
                new_lines = f.readlines()
                self._last_pos = f.tell()
            self._last_size = size
        except OSError:
            return

        for line in new_lines:
            stripped = line.rstrip()
            if not stripped:
                continue
            m = _LINE_RE.match(stripped)
            if m:
                time_str = m.group(1).split(" ")[1]  # HH:MM:SS
                level = m.group(2)
                msg = m.group(3)
            else:
                time_str = ""
                level = "INFO"
                msg = stripped
            self._all_entries.append((time_str, level, msg))

        self._apply_filter()

    def _apply_filter(self):
        self._text.clear()
        search = self._search.text().strip().lower()

        cursor = self._text.textCursor()
        for time_str, level, msg in self._all_entries:
            # Level filter
            if self._active_level != "ALL":
                filter_level = self._active_level
                if filter_level == "WARN":
                    filter_level = "WARNING"
                if level != filter_level:
                    continue

            display = f"[{time_str}]  {level:<8s}  {msg}" if time_str else msg

            # Search filter
            if search and search not in display.lower():
                continue

            fmt = QTextCharFormat()
            color = _LEVEL_COLORS.get(level, T1)
            fmt.setForeground(QColor(color))
            if level == "CRITICAL":
                fmt.setFontWeight(QFont.Weight.Bold)
            fmt.setFont(QFont("Consolas", 10))

            cursor.movePosition(QTextCursor.MoveOperation.End)
            cursor.insertText(display + "\n", fmt)

        if self._auto_scroll:
            self._text.moveCursor(QTextCursor.MoveOperation.End)

    # ── UI actions ───────────────────────────────────────────────────────

    def _set_filter(self, level: str):
        self._active_level = level
        for lvl in ["ALL", "DEBUG", "INFO", "WARN", "ERROR"]:
            btn = getattr(self, f"_fb_{lvl}", None)
            if btn:
                btn.setChecked(lvl == level)
        self._apply_filter()

    def _toggle_auto_scroll(self):
        self._auto_scroll = self._scroll_btn.isChecked()
        self._scroll_btn.setText(f"  Auto-scroll: {'ON' if self._auto_scroll else 'OFF'}")
        if self._auto_scroll:
            self._text.moveCursor(QTextCursor.MoveOperation.End)

    def _on_scroll(self):
        sb = self._text.verticalScrollBar()
        at_bottom = sb.value() >= sb.maximum() - 10
        if not at_bottom and self._auto_scroll:
            self._auto_scroll = False
            self._scroll_btn.setChecked(False)
            self._scroll_btn.setText("  Auto-scroll: OFF")
        elif at_bottom and not self._auto_scroll:
            self._auto_scroll = True
            self._scroll_btn.setChecked(True)
            self._scroll_btn.setText("  Auto-scroll: ON")

    def _open_folder(self):
        import os
        import subprocess

        log_path = LOG_DIR.resolve()
        log_path.mkdir(exist_ok=True)
        if os.name == "nt":
            subprocess.Popen(["explorer", str(log_path)])
        else:
            subprocess.Popen(["xdg-open", str(log_path)])

    # ── Override close to just hide ──────────────────────────────────────

    def closeEvent(self, event):
        self.hide()
        event.ignore()

    def showEvent(self, event):
        super().showEvent(event)
        QTimer.singleShot(50, lambda: _set_titlebar_color(self))
        self._populate_dates()
        self._full_reload()
