"""
OSINT Profiler v2.0 — Main Window
Frosted Cream & Sage theme · merged header · QSplitter results · collapsible modules
"""

from __future__ import annotations

import ctypes
import json
import os
import sys
import threading
from datetime import datetime

import qtawesome as qta
from PyQt6.QtCore import (
    QByteArray,
    QEasingCurve,
    QEvent,
    QObject,
    QPropertyAnimation,
    QSize,
    Qt,
    QThread,
    QTimer,
    pyqtSignal,
)
from PyQt6.QtGui import QColor, QCursor, QFont, QPainter
from PyQt6.QtWidgets import (
    QComboBox,
    QDialog,
    QFrame,
    QGraphicsDropShadowEffect,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QScrollBar,
    QSizePolicy,
    QSplitter,
    QStackedWidget,
    QTabBar,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from app.db import SessionLocal, init_db
from app.models import Finding, Suspect
from core.worker import Worker
from ui.image_recon_page import ImageReconPage
from ui.intel_brief_page import IntelBriefPage
from ui.widgets.cyber_card import CyberCard
from utils.validators import sanitize_input

# ── Frosted Cream & Sage Palette (Intensified) ──────────────────────────────
BG = "#E0DCD1"  # rich bone (main bg)
PANEL = "#7B68AE"  # medium purple (header bar — user-locked)
CARD = "#F5F4F0"  # off-white silk (card bodies)
SURFACE = "#97A396"  # deep sage green (secondary control bar)
HOVER = "#D5D0C5"  # hover state
SKY = "#97A396"  # deep sage green (primary accent)
INDIGO = "#BFAEDF"  # rich heather purple (secondary)
GREEN = "#97A396"  # sage green (success)
PINK = "#C18991"  # palette red/rose
AMBER = "#E0AC73"  # warm orange
ORANGE = "#C58C5A"  # intense muted ochre (accent buttons)
RED = "#A04848"  # muted red (error)
T1 = "#2A2A2A"  # darkest charcoal (primary text)
T2 = "#3A3A3A"  # very dark gray (secondary text)
T3 = "#606060"  # dark gray (disabled text)
BORDER = "#C5C0B5"  # warm gray border
CYAN = "#C58C5A"  # ochre accent (special)
TEAL = "#4A90A4"  # Image Recon accent colour
VALNUM = "#A8BAC7"  # strong blue slate grey (value numbers)


# ── 3D helper utilities (must be defined before style constants) ──────────────


def _hex_to_rgba(hex_color: str, alpha: float = 0.12) -> str:
    h = hex_color.lstrip("#")
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    return f"rgba({r},{g},{b},{alpha})"


def _lighter(hex_color: str, factor: float = 0.35) -> str:
    """Return a lighter shade of a hex color for 3D highlight edges."""
    h = hex_color.lstrip("#")
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    r = min(255, int(r + (255 - r) * factor))
    g = min(255, int(g + (255 - g) * factor))
    b = min(255, int(b + (255 - b) * factor))
    return f"#{r:02X}{g:02X}{b:02X}"


def _darker(hex_color: str, factor: float = 0.30) -> str:
    """Return a darker shade of a hex color for 3D shadow edges."""
    h = hex_color.lstrip("#")
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    r = max(0, int(r * (1 - factor)))
    g = max(0, int(g * (1 - factor)))
    b = max(0, int(b * (1 - factor)))
    return f"#{r:02X}{g:02X}{b:02X}"


def _set_titlebar_color(widget, hex_color: str = "#7B68AE"):
    """Set the Windows 11 title bar color using DWM API."""
    if sys.platform != "win32":
        return
    try:
        hwnd = int(widget.winId())
        h = hex_color.lstrip("#")
        # DWM uses COLORREF: 0x00BBGGRR
        r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
        color = ctypes.c_int(r | (g << 8) | (b << 16))
        # DWMWA_CAPTION_COLOR = 35
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            hwnd, 35, ctypes.byref(color), ctypes.sizeof(color)
        )
        # Auto-contrast title text & immersive dark mode from background luminance
        lum = 0.299 * r + 0.587 * g + 0.114 * b
        is_dark = lum < 140
        dark_mode = ctypes.c_int(1 if is_dark else 0)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            hwnd, 20, ctypes.byref(dark_mode), ctypes.sizeof(dark_mode)
        )
        # DWMWA_TEXT_COLOR = 36 (COLORREF: 0x00BBGGRR)
        text_color = ctypes.c_int(0x00FAF1F3 if is_dark else 0x002A2A2A)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            hwnd, 36, ctypes.byref(text_color), ctypes.sizeof(text_color)
        )
    except Exception:
        pass


def _apply_shadow(widget, blur: int = 32, offset: int = 8, alpha: int = 140):
    """Apply a QGraphicsDropShadowEffect for a lifted/raised appearance."""
    shadow = QGraphicsDropShadowEffect(widget)
    shadow.setBlurRadius(blur)
    shadow.setOffset(offset, offset)
    shadow.setColor(QColor(0, 0, 0, alpha))
    widget.setGraphicsEffect(shadow)


_GLOBAL_CSS = f"""
QMainWindow {{
    background: {BG};
    color: {T1};
    font-family: "Segoe UI", "Consolas", monospace;
    font-size: 14px;
    font-weight: bold;
}}
QScrollBar:vertical {{
    background: {_darker(BG, 0.08)}; width: 11px; border-radius: 5px;
    border-top: 1px solid {_darker(BORDER, 0.20)};
    border-left: 1px solid {_darker(BORDER, 0.15)};
    border-right: 1px solid {_lighter(BORDER, 0.20)};
}}
QScrollBar::handle:vertical {{
    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
        stop:0 {_lighter(BORDER, 0.20)}, stop:0.5 {BORDER}, stop:1 {_darker(BORDER, 0.25)});
    border-radius: 5px; min-height: 32px;
    border-top: 2px solid {_lighter(BORDER, 0.40)};
    border-left: 2px solid {_lighter(BORDER, 0.35)};
    border-bottom: 2px solid {_darker(BORDER, 0.38)};
    border-right: 2px solid {_darker(BORDER, 0.32)};
}}
QScrollBar::handle:vertical:hover {{
    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
        stop:0 {_lighter(T3, 0.25)}, stop:0.5 {T3}, stop:1 {_darker(T3, 0.25)});
}}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
QScrollBar:horizontal {{ height: 6px; background: {CARD}; border-radius: 3px; }}
QScrollBar::handle:horizontal {{ background: {BORDER}; border-radius: 3px; min-width: 28px; }}
QScrollBar::handle:horizontal:hover {{ background: {T3}; }}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{ width: 0; }}
QToolTip {{
    background: {CARD}; color: {T1};
    border-top: 2px solid {_lighter(PANEL, 0.40)};
    border-left: 3px solid {PANEL};
    border-bottom: 3px solid {_darker(PANEL, 0.45)};
    border-right: 2px solid {_darker(PANEL, 0.35)};
    font-size: 13px; font-weight: 900; padding: 6px 10px; border-radius: 8px;
}}
QComboBox {{
    background: {CARD}; color: {T1};
    border-top: 4px solid #FFFFFF;
    border-left: 4px solid #F8F8F6;
    border-bottom: 4px solid {_darker(BORDER, 0.52)};
    border-right: 4px solid {_darker(BORDER, 0.44)};
    border-radius: 8px; padding: 7px 14px; font-size: 14px; font-weight: 900;
}}
QComboBox::drop-down {{ border: none; }}
QComboBox QAbstractItemView {{
    background: {CARD}; color: {T1}; border: 1px solid {BORDER};
    selection-background-color: {INDIGO}; selection-color: {T1};
    font-size: 14px; outline: none;
}}
QComboBox QAbstractItemView::item {{
    padding: 0px 4px;
    border-left: 2px solid transparent;
}}
QComboBox QAbstractItemView::item:hover {{
    background: {INDIGO}; color: {T1};
    border-left: 2px solid {PANEL};
}}
"""

_BTN_SCAN = f"""
QPushButton {{
    background: {ORANGE}; color: #2A2A2A; font-weight: 900; font-size: 15px;
    border-top: 4px solid {_lighter(ORANGE, 0.72)}; border-left: 4px solid {_lighter(ORANGE, 0.65)};
    border-bottom: 4px solid {_darker(ORANGE, 0.60)}; border-right: 4px solid {_darker(ORANGE, 0.52)};
    border-radius: 10px; padding: 10px 28px;
}}
QPushButton:hover {{
    background: #B07035;
    border-top: 4px solid {_lighter("#B07035", 0.62)}; border-left: 4px solid {_lighter("#B07035", 0.55)};
    border-bottom: 4px solid {_darker("#B07035", 0.55)}; border-right: 4px solid {_darker("#B07035", 0.48)};
}}
QPushButton:pressed {{
    background: {_darker(ORANGE, 0.22)};
    border-top: 4px solid {_darker(ORANGE, 0.60)}; border-left: 4px solid {_darker(ORANGE, 0.52)};
    border-bottom: 4px solid {_lighter(ORANGE, 0.72)}; border-right: 4px solid {_lighter(ORANGE, 0.65)};
}}
QPushButton:disabled {{ background: {HOVER}; color: {T3}; border: 2px solid {BORDER}; }}
"""

_BTN_TOOL = f"""
QPushButton {{
    background: {CARD}; color: {T1};
    border-top: 4px solid #FFFFFF; border-left: 4px solid #F8F8F6;
    border-bottom: 4px solid {_darker(BORDER, 0.52)}; border-right: 4px solid {_darker(BORDER, 0.44)};
    border-radius: 10px; font-size: 13px; font-weight: 900; padding: 7px 14px;
}}
QPushButton:hover {{
    background: {HOVER}; color: {T1};
    border-top: 4px solid #FFFFFF; border-left: 4px solid #F8F8F6;
    border-bottom: 4px solid {_darker(SKY, 0.52)}; border-right: 4px solid {_darker(SKY, 0.44)};
}}
QPushButton:pressed {{
    background: {_darker(CARD, 0.10)};
    border-top: 4px solid {_darker(BORDER, 0.52)}; border-left: 4px solid {_darker(BORDER, 0.44)};
    border-bottom: 4px solid #FFFFFF; border-right: 4px solid #F8F8F6;
}}
"""

_BTN_TOOL_HL = f"""
QPushButton {{
    background: {_lighter(SKY, 0.60)}; color: {T1};
    border-top: 4px solid {_lighter(SKY, 0.72)}; border-left: 4px solid {_lighter(SKY, 0.65)};
    border-bottom: 4px solid {_darker(SKY, 0.58)}; border-right: 4px solid {_darker(SKY, 0.50)};
    border-radius: 10px; font-size: 13px; padding: 7px 14px; font-weight: 900;
}}
QPushButton:hover {{
    background: {_lighter(SKY, 0.55)};
    border-top: 4px solid {_lighter(SKY, 0.78)}; border-left: 4px solid {_lighter(SKY, 0.70)};
    border-bottom: 4px solid {_darker(SKY, 0.62)}; border-right: 4px solid {_darker(SKY, 0.54)};
}}
QPushButton:pressed {{
    background: {_lighter(SKY, 0.50)};
    border-top: 4px solid {_darker(SKY, 0.58)}; border-left: 4px solid {_darker(SKY, 0.50)};
    border-bottom: 4px solid {_lighter(SKY, 0.72)}; border-right: 4px solid {_lighter(SKY, 0.65)};
}}
"""

_BTN_STOP = f"""
QPushButton {{
    background: {_lighter(RED, 0.65)}; color: {RED};
    border-top: 4px solid {_lighter(RED, 0.72)}; border-left: 4px solid {_lighter(RED, 0.65)};
    border-bottom: 4px solid {_darker(RED, 0.58)}; border-right: 4px solid {_darker(RED, 0.50)};
    border-radius: 10px; font-size: 13px; font-weight: 900; padding: 7px 14px;
}}
QPushButton:hover {{
    background: {_lighter(RED, 0.55)};
    border-top: 4px solid {_lighter(RED, 0.68)}; border-left: 4px solid {_lighter(RED, 0.60)};
    border-bottom: 4px solid {_darker(RED, 0.62)}; border-right: 4px solid {_darker(RED, 0.54)};
}}
QPushButton:pressed {{
    background: {_lighter(RED, 0.50)};
    border-top: 4px solid {_darker(RED, 0.58)}; border-left: 4px solid {_darker(RED, 0.50)};
    border-bottom: 4px solid {_lighter(RED, 0.72)}; border-right: 4px solid {_lighter(RED, 0.65)};
}}
"""

_BTN_REFRESH = f"""
QPushButton {{
    background: {_lighter(INDIGO, 0.65)}; color: {_darker(INDIGO, 0.40)};
    border-top: 4px solid {_lighter(INDIGO, 0.72)}; border-left: 4px solid {_lighter(INDIGO, 0.65)};
    border-bottom: 4px solid {_darker(INDIGO, 0.58)}; border-right: 4px solid {_darker(INDIGO, 0.50)};
    border-radius: 10px; font-size: 13px; font-weight: 900; padding: 7px 14px;
}}
QPushButton:hover {{
    background: {_lighter(INDIGO, 0.55)};
    border-top: 4px solid {_lighter(INDIGO, 0.68)}; border-left: 4px solid {_lighter(INDIGO, 0.60)};
    border-bottom: 4px solid {_darker(INDIGO, 0.62)}; border-right: 4px solid {_darker(INDIGO, 0.54)};
}}
QPushButton:pressed {{
    background: {_lighter(INDIGO, 0.50)};
    border-top: 4px solid {_darker(INDIGO, 0.58)}; border-left: 4px solid {_darker(INDIGO, 0.50)};
    border-bottom: 4px solid {_lighter(INDIGO, 0.72)}; border-right: 4px solid {_lighter(INDIGO, 0.65)};
}}
"""

_PLATFORM_COLORS = {
    "Twitter": "#809EB1",
    "Reddit": "#C58C5A",
    "GitHub": "#BFAEDF",
    "Sherlock": "#97A396",
    "Instagram": "#E0A091",
    "Snapchat": "#C9B96E",
    "Telegram": "#80B9DB",
    "Discord": "#A88EDF",
    "Twitch": "#CB9EE5",
    "LinkedIn": "#6B9DC8",
    "Pinterest": "#C18991",
    "Dark Web": "#A57E5A",
    "Breach Aggregator": "#E0AC73",
    "Pastebin Scanner": "#8ACFC4",
    "Email Profiler": "#80A1DB",
    "HIBP": AMBER,
    "ipinfo.io": "#80B9DB",
    "Shodan": ORANGE,
    "DNS": "#A8BAC7",
    "WHOIS": "#97A396",
    "crt.sh": GREEN,
    "Normalization": T3,
    "Phone Profiler": "#98C7A2",
    "Phone Intelligence": "#80B9DB",
    "Number Format": T2,
    "Carrier Lookup": "#80B9DB",
    "Number Type": "#80B9DB",
    "Geolocation": "#80B9DB",
    "Timezone Lookup": T2,
    "IP Profiler": "#80BADF",
    "Domain Profiler": "#97A396",
}

# ── Module meta: real icons + brand colours ──────────────────────────────────

# (qtawesome icon name, brand colour)
_MODULE_META: dict[str, tuple[str, str]] = {
    "Twitter": ("fa5b.twitter", "#809EB1"),
    "Reddit": ("fa5b.reddit-alien", "#C58C5A"),
    "GitHub": ("fa5b.github", "#BFAEDF"),
    "Sherlock": ("fa5s.user-secret", "#97A396"),
    "Instagram": ("fa5b.instagram", "#E0A091"),
    "Snapchat": ("fa5b.snapchat-ghost", "#C9B96E"),
    "Telegram": ("fa5b.telegram-plane", "#80B9DB"),
    "Discord": ("fa5b.discord", "#A88EDF"),
    "Twitch": ("fa5b.twitch", "#CB9EE5"),
    "LinkedIn": ("fa5b.linkedin", "#6B9DC8"),
    "Pinterest": ("fa5b.pinterest-p", "#C18991"),
    "Dark Web": ("fa5s.spider", "#A57E5A"),
    "Breach Aggregator": ("fa5s.lock-open", "#E0AC73"),
    "Pastebin Scanner": ("fa5s.clipboard-list", "#8ACFC4"),
    "Email Profiler": ("fa5s.envelope", "#80A1DB"),
    "Phone Profiler": ("fa5s.phone-alt", "#98C7A2"),
    "IP Profiler": ("fa5s.globe", "#80BADF"),
    "Domain Profiler": ("fa5s.server", "#97A396"),
}


# ── Instagram Login Dialog ────────────────────────────────────────────────────


class _InstagramLoginDialog(QDialog):
    """GUI popup for Instagram credentials when session is missing/expired."""

    def __init__(self, reason: str, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Instagram Login Required")
        self.setFixedWidth(420)
        self.setStyleSheet(
            f"background: {CARD}; color: {T1}; font-family: 'Segoe UI'; font-size: 13px;"
        )

        layout = QVBoxLayout(self)
        layout.setSpacing(12)
        layout.setContentsMargins(24, 20, 24, 20)

        # Reason label
        reason_lbl = QLabel(reason)
        reason_lbl.setWordWrap(True)
        reason_lbl.setStyleSheet(
            f"color: {ORANGE}; font-weight: bold; font-size: 13px; background: transparent;"
        )
        layout.addWidget(reason_lbl)

        info = QLabel("Your password is NOT stored. Only a session cookie is saved locally.")
        info.setWordWrap(True)
        info.setStyleSheet(f"color: {T3}; font-size: 11px; background: transparent;")
        layout.addWidget(info)

        # Username
        layout.addWidget(QLabel("Username:"))
        self._user_input = QLineEdit()
        self._user_input.setPlaceholderText("Instagram username")
        self._user_input.setStyleSheet(
            f"background: #FFFFFF; border: 1px solid {BORDER}; border-radius: 6px; padding: 8px; color: {T1};"
        )
        layout.addWidget(self._user_input)

        # Password
        layout.addWidget(QLabel("Password:"))
        self._pass_input = QLineEdit()
        self._pass_input.setEchoMode(QLineEdit.EchoMode.Password)
        self._pass_input.setPlaceholderText("Instagram password")
        self._pass_input.setStyleSheet(
            f"background: #FFFFFF; border: 1px solid {BORDER}; border-radius: 6px; padding: 8px; color: {T1};"
        )
        layout.addWidget(self._pass_input)

        # Buttons
        btn_row = QHBoxLayout()
        skip_btn = QPushButton("Skip Instagram")
        skip_btn.setStyleSheet(
            f"background: {BG}; color: {T2}; border: 1px solid {BORDER}; border-radius: 8px; padding: 8px 16px; font-weight: bold;"
        )
        skip_btn.clicked.connect(self.reject)
        btn_row.addWidget(skip_btn)

        login_btn = QPushButton("Login")
        login_btn.setStyleSheet(
            f"background: {ORANGE}; color: #FFFFFF; border: none; border-radius: 8px; padding: 8px 24px; font-weight: bold;"
        )
        login_btn.clicked.connect(self.accept)
        login_btn.setDefault(True)
        btn_row.addWidget(login_btn)
        layout.addLayout(btn_row)

        # Pre-fill username from config
        from modules.instagram_scraper import _get_instagram_user

        saved = _get_instagram_user()
        if saved:
            self._user_input.setText(saved)
            self._pass_input.setFocus()

    def get_credentials(self):
        return self._user_input.text().strip(), self._pass_input.text()


class _ApiKeyDialog(QDialog):
    """Generic popup for fixing API keys mid-scan."""

    def __init__(self, info: dict, parent=None):
        super().__init__(parent)
        module = info.get("module", "Module")
        self.setWindowTitle(f"API Key Required — {module}")
        self.setFixedWidth(480)
        self.setStyleSheet(
            f"background: {CARD}; color: {T1}; font-family: 'Segoe UI'; font-size: 13px;"
        )

        layout = QVBoxLayout(self)
        layout.setSpacing(12)
        layout.setContentsMargins(24, 20, 24, 20)

        title_lbl = QLabel(module)
        title_lbl.setStyleSheet(
            f"color: {ORANGE}; font-weight: 900; font-size: 16px; background: transparent;"
        )
        layout.addWidget(title_lbl)

        reason_map = {
            "missing": "API key is not configured.",
            "invalid": "API key was rejected by the service.",
            "expired": "API key has expired.",
            "rate_limited": "API rate limit exceeded — a valid key may fix this.",
        }
        reason_text = reason_map.get(info.get("reason", ""), info.get("reason", "Unknown error"))
        reason_lbl = QLabel(reason_text)
        reason_lbl.setWordWrap(True)
        reason_lbl.setStyleSheet(
            f"color: {RED}; font-weight: bold; font-size: 13px; background: transparent;"
        )
        layout.addWidget(reason_lbl)

        detail = info.get("detail", "")
        if detail:
            detail_lbl = QLabel(detail)
            detail_lbl.setWordWrap(True)
            detail_lbl.setStyleSheet(f"color: {T3}; font-size: 11px; background: transparent;")
            layout.addWidget(detail_lbl)

        self._inputs = {}
        for entry in info.get("keys", []):
            display_name, section, key, current_val = (
                entry[0],
                entry[1],
                entry[2],
                entry[3] if len(entry) > 3 else "",
            )
            lbl = QLabel(f"{display_name}:")
            lbl.setStyleSheet(f"color: {T1}; font-weight: bold; background: transparent;")
            layout.addWidget(lbl)

            inp = QLineEdit()
            inp.setPlaceholderText(f"Enter {display_name}")
            inp.setText(current_val or "")
            inp.setStyleSheet(
                f"background: #FFFFFF; border: 1px solid {BORDER}; border-radius: 6px; padding: 8px; color: {T1};"
            )
            layout.addWidget(inp)
            self._inputs[(section, key)] = inp

        btn_row = QHBoxLayout()
        skip_btn = QPushButton(f"Skip {module}")
        skip_btn.setStyleSheet(
            f"background: {BG}; color: {T2}; border: 1px solid {BORDER}; border-radius: 8px; padding: 8px 16px; font-weight: bold;"
        )
        skip_btn.clicked.connect(self.reject)
        btn_row.addWidget(skip_btn)

        save_btn = QPushButton("Save && Retry")
        save_btn.setStyleSheet(
            f"background: {ORANGE}; color: #FFFFFF; border: none; border-radius: 8px; padding: 8px 24px; font-weight: bold;"
        )
        save_btn.clicked.connect(self.accept)
        save_btn.setDefault(True)
        btn_row.addWidget(save_btn)
        layout.addLayout(btn_row)

    def get_result(self):
        keys = {}
        for (section, key), inp in self._inputs.items():
            val = inp.text().strip()
            if val:
                keys[(section, key)] = val
        return keys


class _CredentialBridge(QObject):
    """Thread-safe bridge: worker thread requests credentials, main thread shows dialog."""

    request_credentials = pyqtSignal(str)  # reason → main thread
    credentials_ready = pyqtSignal(str, str)  # username, password → worker thread

    def __init__(self, parent=None):
        super().__init__(parent)
        self._username = None
        self._password = None
        self._event = None
        self.request_credentials.connect(
            self._show_dialog, Qt.ConnectionType.BlockingQueuedConnection
        )

    def _show_dialog(self, reason: str):
        from PyQt6.QtWidgets import QApplication

        parent = QApplication.activeWindow()
        dlg = _InstagramLoginDialog(reason, parent)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self._username, self._password = dlg.get_credentials()
        else:
            self._username, self._password = None, None

    def request(self, reason: str):
        """Called from worker thread. Blocks until user responds."""
        self.request_credentials.emit(reason)
        return self._username, self._password


# Global credential bridge — initialized once
_credential_bridge = None


def _init_credential_bridge():
    global _credential_bridge
    if _credential_bridge is None:
        _credential_bridge = _CredentialBridge()
        # Set the callback on the instagram scraper module
        from modules import instagram_scraper

        instagram_scraper.credential_callback = _credential_bridge.request


class _ApiKeyBridge(QObject):
    """Thread-safe bridge: worker thread requests API key fix, main thread shows dialog."""

    request_key = pyqtSignal(str)  # JSON-serialized info → main thread

    def __init__(self, parent=None):
        super().__init__(parent)
        self._action = "skip"
        self._keys = {}
        self._request_lock = threading.Lock()
        self.request_key.connect(self._show_dialog, Qt.ConnectionType.BlockingQueuedConnection)

    def _show_dialog(self, info_json: str):
        info = json.loads(info_json)
        from PyQt6.QtWidgets import QApplication

        parent = QApplication.activeWindow()
        dlg = _ApiKeyDialog(info, parent)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self._action = "retry"
            self._keys = dlg.get_result()
        else:
            self._action = "skip"
            self._keys = {}

    def request(self, info: dict):
        """Called from worker thread. Blocks until user responds.
        _request_lock serializes concurrent callers so _action/_keys are
        never overwritten by a second dialog before the first caller reads them."""
        with self._request_lock:
            self.request_key.emit(json.dumps(info))
            return self._action, self._keys


_api_key_bridge = None


def _init_api_key_bridge():
    global _api_key_bridge
    if _api_key_bridge is None:
        _api_key_bridge = _ApiKeyBridge()
        from core import worker

        worker.api_key_callback = _api_key_bridge.request


# ── Worker Thread ─────────────────────────────────────────────────────────────


class _WorkerThread(QThread):
    progress = pyqtSignal(str)
    module_status = pyqtSignal(str, str, str)  # name, status, msg
    results_ready = pyqtSignal(list)

    def __init__(
        self,
        identifier: str,
        allowed_platforms: set | None = None,
        batch_id: int | None = None,
        parent=None,
    ):
        super().__init__(parent)
        self._identifier = identifier
        self._allowed_platforms = allowed_platforms
        self._batch_id = batch_id
        self._worker: Worker | None = None
        self._stopped = False

    def run(self):
        self._worker = Worker()
        self._worker.progress.connect(self._relay_progress)
        self._worker.module_status.connect(self._relay_module)
        self._worker.run_scans(self._identifier, self._allowed_platforms, self._batch_id)
        if self._stopped:
            return
        # Worker wrote findings to DB — fetch them for the UI
        db = SessionLocal()
        try:
            suspect = (
                db.query(Suspect)
                .filter(Suspect.input_value == self._identifier)
                .order_by(Suspect.created_at.desc())
                .first()
            )
            if suspect:
                findings = db.query(Finding).filter(Finding.suspect_id == suspect.id).all()
                for f in findings:
                    db.expunge(f)
                self.results_ready.emit(findings)
            else:
                self.results_ready.emit([])
        finally:
            db.close()

    def _relay_progress(self, msg: str):
        if not self._stopped:
            self.progress.emit(msg)

    def _relay_module(self, name: str, status: str, msg: str = ""):
        if not self._stopped:
            self.module_status.emit(name, status, msg)

    def stop(self):
        self._stopped = True
        if self._worker:
            self._worker._stop_flag = True


# ── Module tiles ─────────────────────────────────────────────────────────────


class _ModuleTile(QFrame):
    _ICON_SZ = QSize(26, 26)

    def __init__(self, name: str, parent=None):
        super().__init__(parent)
        self._name = name
        fa_name, brand = _MODULE_META.get(name, ("fa5s.circle", T2))
        self._brand = brand
        self._fa_name = fa_name

        outer = QVBoxLayout(self)
        outer.setContentsMargins(10, 7, 10, 7)
        outer.setSpacing(2)

        # ── Top row: icon + module name ────────────────────────────────────
        top_widget = QWidget()
        top_widget.setStyleSheet("background: transparent; border: none;")
        top_row = QHBoxLayout(top_widget)
        top_row.setContentsMargins(0, 0, 0, 0)
        top_row.setSpacing(8)

        self._icon = QLabel()
        self._icon.setFixedSize(28, 28)
        self._icon.setStyleSheet("background: transparent; border: none;")
        top_row.addWidget(self._icon, 0, Qt.AlignmentFlag.AlignVCenter)

        self._lbl = QLabel(name)
        self._lbl.setStyleSheet(
            f"font-size: 13px; color: {T1}; background: transparent; border: none; font-weight: 700;"
        )
        top_row.addWidget(self._lbl, 1)
        outer.addWidget(top_widget)

        self._apply_style("pending", "")
        _apply_shadow(self, blur=30, offset=7, alpha=135)

    def _set_icon(self, fa_name: str, color: str):
        ico = qta.icon(fa_name, color=color)
        self._icon.setPixmap(ico.pixmap(self._ICON_SZ))

    def _apply_style(self, status: str, msg: str):
        brand = self._brand
        if status == "pending":
            bg, left_c = _lighter(brand, 0.80), brand
            self._set_icon(self._fa_name, brand)
            name_color, msg_color = T1, T2
            hi, lo = _lighter(brand, 0.75), _darker(brand, 0.52)
        elif status == "running":
            bg, left_c = _lighter(brand, 0.70), brand
            self._set_icon("fa5s.bolt", brand)
            name_color, msg_color = T1, T2
            hi, lo = _lighter(brand, 0.70), _darker(brand, 0.56)
        elif status == "done":
            bg, left_c = _lighter(GREEN, 0.75), GREEN
            self._set_icon("fa5s.check", GREEN)
            name_color = T1
            msg_color = _darker(GREEN, 0.30)
            hi, lo = _lighter(GREEN, 0.70), _darker(GREEN, 0.56)
        elif status == "not_found":
            bg, left_c = _lighter(AMBER, 0.85), AMBER
            self._set_icon("fa5s.search-minus", AMBER)
            name_color = T1
            msg_color = _darker(AMBER, 0.25)
            hi, lo = _lighter(AMBER, 0.80), _darker(AMBER, 0.52)
        elif status == "skipped":
            bg, left_c = _lighter(T3, 0.82), T3
            self._set_icon("fa5s.minus-circle", T3)
            name_color, msg_color = T1, T3
            hi, lo = _lighter(T3, 0.75), _darker(T3, 0.52)
        elif status == "api_error":
            bg, left_c = _lighter(AMBER, 0.75), AMBER
            self._set_icon("fa5s.exclamation-triangle", AMBER)
            name_color = T1
            msg_color = _darker(AMBER, 0.25)
            hi, lo = _lighter(AMBER, 0.70), _darker(AMBER, 0.56)
        else:  # failed
            bg, left_c = _lighter(RED, 0.75), RED
            self._set_icon("fa5s.times", RED)
            name_color = T1
            msg_color = _darker(RED, 0.20)
            hi, lo = _lighter(RED, 0.68), _darker(RED, 0.56)

        self.setStyleSheet(f"""
            QFrame {{
                background: {bg};
                border-top: 4px solid {hi};
                border-left: 5px solid {left_c};
                border-bottom: 4px solid {lo};
                border-right: 4px solid {lo};
                border-radius: 6px;
            }}
            QToolTip {{
                background: {CARD}; color: {T1};
                border-top: 2px solid {_lighter(PANEL, 0.40)};
                border-left: 3px solid {PANEL};
                border-bottom: 3px solid {_darker(PANEL, 0.45)};
                border-right: 2px solid {_darker(PANEL, 0.35)};
                font-size: 13px; font-weight: 900; padding: 6px 10px; border-radius: 8px;
            }}
        """)
        self._lbl.setStyleSheet(
            f"font-size: 13px; color: {name_color}; background: transparent; border: none; font-weight: 700;"
        )
        # Show full message as tooltip on hover (matches _EngineTile in image_recon_page.py)
        show_msg = bool(msg) and status not in ("pending", "running", "skipped")
        if show_msg:
            clean = msg.strip()
            for pfx in ("[+] ", "[X] ", "[!] ", "[*] "):
                if clean.startswith(pfx):
                    clean = clean[len(pfx) :]
                    break
            self.setToolTip(clean)
        else:
            self.setToolTip("")

    def set_status(self, status: str, msg: str = ""):
        self._apply_style(status, msg)


class _ModuleStatusBar(QWidget):
    """Two-row grid of module status tiles — no scrolling needed."""

    MODULES = [
        "Twitter",
        "Reddit",
        "GitHub",
        "Sherlock",
        "Instagram",
        "Snapchat",
        "Telegram",
        "Discord",
        "Twitch",
        "LinkedIn",
        "Pinterest",
        "Dark Web",
        "Breach Aggregator",
        "Pastebin Scanner",
        "Email Profiler",
        "Phone Profiler",
        "IP Profiler",
        "Domain Profiler",
    ]

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("background: transparent;")
        grid = QGridLayout(self)
        grid.setContentsMargins(12, 10, 12, 10)
        grid.setSpacing(8)

        self._tiles: dict[str, _ModuleTile] = {}
        cols = 9  # 18 modules → 2 rows of 9
        for i, name in enumerate(self.MODULES):
            tile = _ModuleTile(name)
            tile.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
            self._tiles[name] = tile
            grid.addWidget(tile, i // cols, i % cols)

        self.setMaximumHeight(148)

    def minimumSizeHint(self):
        return QSize(0, 0)

    def update_module(self, name: str, status: str, msg: str = ""):
        if name in self._tiles:
            self._tiles[name].set_status(status, msg)

    def reset_all(self):
        for t in self._tiles.values():
            t.set_status("pending")


# ── Scrollable findings area ──────────────────────────────────────────────────


def _make_scroll_area() -> tuple[QScrollArea, QVBoxLayout]:
    scroll = QScrollArea()
    scroll.setWidgetResizable(True)
    scroll.setStyleSheet("QScrollArea { border: none; background: #E0DCD1; }")
    container = QWidget()
    container.setStyleSheet("background: #E0DCD1;")
    layout = QVBoxLayout(container)
    layout.setContentsMargins(12, 8, 12, 8)
    layout.setSpacing(8)
    layout.addStretch()
    scroll.setWidget(container)
    return scroll, layout


def _empty_label(text: str) -> QLabel:
    lbl = QLabel(text)
    lbl.setStyleSheet(f"color: {T3}; font-size: 15px; padding: 40px;")
    lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
    return lbl


# ── Conclusion generator & widget ────────────────────────────────────────────

_SOCIAL_SRC = {
    "Twitter",
    "Reddit",
    "GitHub",
    "Instagram",
    "Snapchat",
    "Telegram",
    "Discord",
    "Twitch",
    "LinkedIn",
    "Pinterest",
}


def _compute_threat_score(findings: list) -> int:
    """
    Compute a 0–100 threat/exposure score from Finding ORM objects.

    Uses deduplicated, weighted signals — NOT raw finding counts:

        Signal                     Weight   Cap   Max
        ────────────────────────── ──────   ───   ────
        Dark web unique hits         25      4    100
        Unique data breaches         15      6     90
        Unique paste mentions         8      6     48
        Exposed phone numbers        10      3     30
        Exposed email addresses       5      4     20
        Confirmed social platforms    3     10     30
        Sherlock platform hits      0.2     50     10
        Holehe site registrations  0.25     40     10

    Thresholds: CRITICAL ≥70 · HIGH ≥45 · MEDIUM ≥20 · LOW <20
    """
    import re

    from utils.dark_web_utils import is_dark_web_finding

    # 1. Dark web: unique mentions (dedup by first 100 chars of value)
    dw = len({(f.value or "")[:100] for f in findings if is_dark_web_finding(f) and f.value})

    # 2. Unique data breaches (dedup by first 60 chars — captures breach name)
    br = len(
        {(f.value or "")[:60] for f in findings if "data_breach" in (f.type or "") and f.value}
    )

    # 3. Unique paste mentions (dedup by first 80 chars)
    pa = len({(f.value or "")[:80] for f in findings if "paste" in (f.type or "") and f.value})

    # 4. Exposed email addresses (value must contain @ — excludes text reports)
    em = len(
        {
            (f.value or "").strip().lower()
            for f in findings
            if "email" in (f.type or "") and "@" in (f.value or "")
        }
    )

    # 5. Exposed phone numbers (value must match a phone pattern — excludes reports)
    _ph_re = re.compile(r"^\+?\d[\d\s\-\(\)\.]{5,18}\d$")
    ph = len(
        {
            (f.value or "").strip()
            for f in findings
            if "phone" in (f.type or "") and _ph_re.match((f.value or "").strip())
        }
    )

    # 6. Unique confirmed social platforms (direct platform, high confidence only)
    _DIRECT = {
        "Twitter",
        "Reddit",
        "GitHub",
        "Instagram",
        "Snapchat",
        "Telegram",
        "Discord",
        "Twitch",
        "LinkedIn",
        "Pinterest",
    }
    dp = len(
        {f.source_name for f in findings if f.source_name in _DIRECT and f.confidence == "high"}
    )

    # 7. Sherlock: each username_presence finding = one confirmed platform
    sh = sum(1 for f in findings if (f.type or "") == "username_presence")

    # 8. Holehe: each site_registration finding = one confirmed email usage
    ho = sum(1 for f in findings if (f.type or "") == "site_registration")

    raw = (
        min(dw, 4) * 25
        + min(br, 6) * 15
        + min(pa, 6) * 8
        + min(ph, 3) * 10
        + min(em, 4) * 5
        + min(dp, 10) * 3
        + min(sh, 50) * 0.2
        + min(ho, 40) * 0.25
    )
    return min(100, int(raw))


def _parse_finding_extra(finding) -> dict:
    """Safely parse finding.extra_json whether dict or JSON string."""
    raw = getattr(finding, "extra_json", None)
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
    return {}


def _is_unverified_finding(finding) -> bool:
    """Return True if a finding was blocked, rate-limited, or challenge-gated."""
    extra = _parse_finding_extra(finding)
    ver = extra.get("verification_status", "")
    return ver in ("rate_limited", "blocked_waf", "unverified_challenge")


def _generate_conclusion(
    findings: list, identifier: str, by_source: dict | None = None
) -> tuple[list[tuple[str, str]], str]:
    """Analyse findings and return ([(sentence, color), ...], threat_level_color).
    color is one of: 'red', 'amber', 'green', 'neutral'."""
    types = [f.type or "" for f in findings]
    sources = [f.source_name or "" for f in findings]
    src_set = set(sources)

    # Counts — exclude summary rows from profile hit counts
    social_platforms = sorted(s for s in src_set if s in _SOCIAL_SRC)
    sherlock_hits = [
        f for f in findings if f.source_name == "Sherlock" and f.type != "sherlock_summary"
    ]
    sherlock_verified = [f for f in sherlock_hits if not _is_unverified_finding(f)]
    sherlock_unverified = [f for f in sherlock_hits if _is_unverified_finding(f)]
    sherlock_count = len(sherlock_hits)
    holehe_count = sum(1 for s in sources if s == "Holehe")
    breach_count = sum(1 for t in types if "breach" in t or "data_breach" in t)
    paste_count = sum(1 for t in types if "paste" in t)
    darkweb_count = sum(1 for t in types if "dark_web" in t)

    score = _compute_threat_score(findings)
    if score >= 70:
        level, level_color = "CRITICAL", RED
    elif score >= 45:
        level, level_color = "HIGH", ORANGE
    elif score >= 20:
        level, level_color = "MEDIUM", AMBER
    else:
        level, level_color = "LOW", GREEN

    # Detect scan type
    is_email = any("email_mx" in t or "email_validation" in t or "mx_record" in t for t in types)
    is_phone = any(t.startswith("phone_") for t in types)
    is_ip = any("ip_geo" in t or "open_port" in t for t in types)
    is_domain = any("dns_record" in t or t == "whois" for t in types) and not is_email

    lines: list[tuple[str, str]] = []

    # Opening line
    n_sources = len(set(sources) - {"Unknown"})
    if is_email:
        lines.append(
            (
                f"Email  {identifier}  profiled across {n_sources} source{'s' if n_sources != 1 else ''}.",
                "neutral",
            )
        )
    elif is_phone:
        lines.append(
            (
                f"Phone number  {identifier}  profiled across {n_sources} source{'s' if n_sources != 1 else ''}.",
                "neutral",
            )
        )
    elif is_ip:
        lines.append(
            (
                f"IP address  {identifier}  profiled across {n_sources} source{'s' if n_sources != 1 else ''}.",
                "neutral",
            )
        )
    elif is_domain:
        lines.append(
            (
                f"Domain  {identifier}  profiled across {n_sources} source{'s' if n_sources != 1 else ''}.",
                "neutral",
            )
        )
    else:
        lines.append(
            (
                f"Username  '{identifier}'  scanned across social platforms and breach databases.",
                "neutral",
            )
        )

    # Social presence (username scans)
    if not is_email and not is_phone and not is_ip and not is_domain:
        if social_platforms:
            lines.append((f"Active on: {', '.join(social_platforms)}.", "neutral"))
        if sherlock_count:
            if sherlock_unverified:
                lines.append(
                    (
                        f"Sherlock: {len(sherlock_verified)} verified account"
                        f"{'s' if len(sherlock_verified) != 1 else ''} (HTTP 200), plus "
                        f"{len(sherlock_unverified)} blocked/rate-limited hit"
                        f"{'s' if len(sherlock_unverified) != 1 else ''} needing manual check.",
                        "amber" if not sherlock_verified else "neutral",
                    )
                )
            else:
                lines.append(
                    (
                        f"Sherlock verified {sherlock_count} account"
                        f"{'s' if sherlock_count != 1 else ''} across the web (HTTP 200).",
                        "neutral",
                    )
                )

    # Holehe (email scans)
    if holehe_count:
        lines.append(
            (
                f"Registered on {holehe_count} website{'s' if holehe_count != 1 else ''} (via Holehe).",
                "neutral",
            )
        )

    # Breaches
    if breach_count > 0:
        lines.append(
            (f"Found in {breach_count} data breach{'es' if breach_count != 1 else ''}.", "red")
        )
    else:
        lines.append(("No data breaches detected.", "green"))

    # Pastes
    if paste_count > 0:
        lines.append(
            (
                f"Mentioned in {paste_count} paste site dump{'s' if paste_count != 1 else ''}.",
                "amber",
            )
        )
    else:
        lines.append(("No paste site mentions found.", "green"))

    # Dark web
    if darkweb_count > 0:
        lines.append(
            (f"{darkweb_count} dark web mention{'s' if darkweb_count != 1 else ''} found.", "red")
        )
    else:
        lines.append(("No dark web activity detected.", "green"))

    # Platform tabs breakdown
    if by_source:
        tab_parts = [
            f"{src} ({len(items)})"
            for src, items in sorted(by_source.items(), key=lambda x: -len(x[1]))
            if src not in ("Unknown",)
        ]
        if tab_parts:
            lines.append((f"Platforms scanned: {', '.join(tab_parts)}.", "neutral"))

    # Threat level
    lines.append((f"Overall threat level:  {level}.", "neutral"))

    return lines, level_color


class _ConclusionWidget(QFrame):
    """Styled conclusion summary card for the All Findings tab."""

    _COLOR_MAP = {
        "red": RED,
        "amber": AMBER,
        "green": "#4A6A4E",
        "neutral": T1,
    }

    def __init__(self, lines: list[tuple[str, str]], accent_color: str, parent=None):
        super().__init__(parent)
        self.setObjectName("conclusion_card")
        self.setStyleSheet(f"""
            QFrame#conclusion_card {{
                background: {CARD};
                border-top: 4px solid {_lighter(accent_color, 0.72)};
                border-left: 6px solid {accent_color};
                border-bottom: 4px solid {_darker(accent_color, 0.52)};
                border-right: 4px solid {_darker(accent_color, 0.44)};
                border-radius: 14px;
                margin-bottom: 10px;
            }}
        """)
        _apply_shadow(self, blur=32, offset=8, alpha=140)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 14, 18, 14)
        lay.setSpacing(6)

        # Header
        hdr = QLabel("CONCLUSION")
        hdr.setStyleSheet(
            f"color: {T1}; font-size: 15px; font-weight: 900; letter-spacing: 3px;"
            f" background: transparent; border: none; padding-bottom: 4px;"
        )
        lay.addWidget(hdr)

        # Separator line
        sep = QFrame()
        sep.setFixedHeight(2)
        sep.setStyleSheet(
            f"background: {_lighter(accent_color, 0.55)}; border: none; border-radius: 1px;"
        )
        lay.addWidget(sep)

        # Sentences
        for text, color_key in lines:
            color = self._COLOR_MAP.get(color_key, T1)
            lbl = QLabel(text)
            lbl.setWordWrap(True)
            weight = "800" if color_key in ("red", "amber") else "600"
            lbl.setStyleSheet(
                f"color: {color}; font-size: 14px; font-weight: {weight};"
                f" font-family: Consolas; background: transparent; border: none;"
                f" padding: 2px 0px;"
            )
            lay.addWidget(lbl)


def _generate_batch_conclusion(
    all_findings: list,
    batch_id_map: dict[int, str],  # suspect_id → identifier (only targets with findings)
    batch_total: int,  # total targets queued (including those with 0 findings)
) -> tuple[list[tuple[str, str]], str]:
    """Generate batch-aware conclusion lines for _show_batch_results."""
    lines: list[tuple[str, str]] = []

    n_with = len(batch_id_map)
    target_names = list(batch_id_map.values())

    # Header
    if batch_total == n_with:
        lines.append(
            (
                f"Batch scan — {batch_total} target{'s' if batch_total != 1 else ''}: "
                f"{', '.join(target_names)}.",
                "neutral",
            )
        )
    else:
        no_find = batch_total - n_with
        lines.append(
            (
                f"Batch scan — {batch_total} target{'s' if batch_total != 1 else ''}: "
                f"{', '.join(target_names)}"
                f"{f'  ({no_find} returned no findings)' if no_find else ''}.",
                "neutral",
            )
        )

    # Per-target summary
    for target_num, (sid, identifier) in enumerate(batch_id_map.items(), start=1):
        t_findings = [f for f in all_findings if f.suspect_id == sid]
        sources = [f.source_name or "" for f in t_findings]
        social = sorted(s for s in set(sources) if s in _SOCIAL_SRC)
        breach = sum(1 for f in t_findings if "breach" in (f.type or ""))
        dark = sum(1 for f in t_findings if "dark_web" in (f.type or ""))
        n = len(t_findings)

        parts = [f"{n} finding{'s' if n != 1 else ''}"]
        if social:
            shown = social[:3]
            parts.append(f"active on {', '.join(shown)}{'…' if len(social) > 3 else ''}")
        if breach:
            parts.append(f"{breach} breach{'es' if breach > 1 else ''}")
        if dark:
            parts.append(f"{dark} dark web mention{'s' if dark > 1 else ''}")

        color = "red" if (breach or dark) else "neutral"
        lines.append((f"  Target {target_num} — {identifier}:  {' · '.join(parts)}.", color))

    # Aggregate totals
    total = len(all_findings)
    total_breach = sum(1 for f in all_findings if "breach" in (f.type or ""))
    total_dark = sum(1 for f in all_findings if "dark_web" in (f.type or ""))
    n_src = len({f.source_name for f in all_findings if f.source_name} - {"Unknown"})

    lines.append(
        (
            f"Combined: {total} total findings across {n_src} source{'s' if n_src != 1 else ''}.",
            "neutral",
        )
    )

    if total_breach:
        lines.append(
            (
                f"{total_breach} data breach{'es' if total_breach > 1 else ''} detected across all targets.",
                "red",
            )
        )
    else:
        lines.append(("No data breaches detected across all targets.", "green"))

    if total_dark:
        lines.append(
            (
                f"{total_dark} dark web mention{'s' if total_dark > 1 else ''} across all targets.",
                "red",
            )
        )
    else:
        lines.append(("No dark web activity detected across all targets.", "green"))

    # Overall threat level
    score = _compute_threat_score(all_findings)
    if score >= 70:
        level, level_color = "CRITICAL", RED
    elif score >= 45:
        level, level_color = "HIGH", ORANGE
    elif score >= 20:
        level, level_color = "MEDIUM", AMBER
    else:
        level, level_color = "LOW", GREEN

    lines.append((f"Overall batch threat level:  {level}.", "neutral"))
    return lines, level_color


class _TabSummaryWidget(QFrame):
    """Styled summary card shown at the top of each platform tab."""

    def __init__(self, title: str, lines: list, accent_color: str = SKY, parent=None):
        super().__init__(parent)
        self.setObjectName("tab_summary_card")
        self.setStyleSheet(f"""
            QFrame#tab_summary_card {{
                background: {CARD};
                border-top: 4px solid {_lighter(accent_color, 0.72)};
                border-left: 6px solid {accent_color};
                border-bottom: 4px solid {_darker(accent_color, 0.52)};
                border-right: 4px solid {_darker(accent_color, 0.44)};
                border-radius: 14px;
                margin-bottom: 10px;
            }}
        """)
        _apply_shadow(self, blur=32, offset=8, alpha=140)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 14, 18, 14)
        lay.setSpacing(5)

        hdr = QLabel(title)
        hdr.setStyleSheet(
            f"color: {T1}; font-size: 14px; font-weight: 900; letter-spacing: 2px;"
            f" background: transparent; border: none; padding-bottom: 4px;"
        )
        lay.addWidget(hdr)

        sep = QFrame()
        sep.setFixedHeight(2)
        sep.setStyleSheet(
            f"background: {_lighter(accent_color, 0.55)}; border: none; border-radius: 1px;"
        )
        lay.addWidget(sep)

        for text in lines:
            lbl = QLabel(text)
            lbl.setWordWrap(True)
            lbl.setStyleSheet(
                f"color: {T2}; font-size: 13px; font-weight: 600;"
                f" font-family: Consolas; background: transparent; border: none; padding: 1px 0px;"
            )
            lay.addWidget(lbl)


# ── Overview tab ──────────────────────────────────────────────────────────────


class _OverviewTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("background: transparent;")

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea { border: none; background: transparent; }")
        container = QWidget()
        container.setStyleSheet("background: transparent;")
        layout = QVBoxLayout(container)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(14)
        scroll.setWidget(container)
        outer.addWidget(scroll)

        # Stats grid
        self._grid = QGridLayout()
        self._grid.setSpacing(12)

        self._stat_widgets: dict[str, QLabel] = {}
        stats = [
            ("Total Findings", "0", T1, SKY),
            ("Social Profiles", "0", T1, GREEN),
            ("Data Breaches", "0", T1, AMBER),
            ("Paste Mentions", "0", T1, ORANGE),
            ("Dark Web Hits", "0", T1, RED),
            ("Emails Found", "0", T1, SKY),
            ("Phones Found", "0", T1, PINK),
            ("Threat Score", "---", T1, INDIGO),
        ]

        for i, (label, val, val_color, border_color) in enumerate(stats):
            frame = QFrame()
            frame.setObjectName(f"stat_{i}")
            frame.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
            frame.setMinimumHeight(100)
            frame.setMinimumWidth(140)
            frame.setStyleSheet(f"""
                QFrame#{f"stat_{i}"} {{
                    background: {_lighter(border_color, 0.72)};
                    border-top: 4px solid {_lighter(border_color, 0.72)};
                    border-left: 4px solid {_lighter(border_color, 0.65)};
                    border-bottom: 4px solid {_darker(border_color, 0.55)};
                    border-right: 4px solid {_darker(border_color, 0.46)};
                    border-radius: 14px;
                }}
            """)
            _apply_shadow(frame, blur=36, offset=10, alpha=155)
            fl = QVBoxLayout(frame)
            fl.setContentsMargins(10, 14, 10, 10)
            fl.setSpacing(4)

            val_lbl = QLabel(val)
            val_lbl.setMinimumHeight(40)
            val_lbl.setStyleSheet(
                f"color: {val_color}; font-size: 32px; font-weight: 900; font-family: Consolas; background: transparent; border: none;"
            )
            val_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            fl.addWidget(val_lbl)

            lbl = QLabel(label)
            lbl.setStyleSheet(
                f"color: {T1}; font-size: 13px; font-weight: 900; background: transparent; border: none;"
            )
            lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            fl.addWidget(lbl)

            self._stat_widgets[label] = val_lbl
            self._grid.addWidget(frame, i // 4, i % 4)

        layout.addLayout(self._grid)

        # Threat level banner
        self._threat_banner = QFrame()
        self._threat_banner.setMinimumHeight(52)
        self._threat_banner.setStyleSheet(f"""QFrame {{
            background: {CARD};
            border-top: 4px solid #FFFFFF;
            border-left: 4px solid #F8F8F6;
            border-bottom: 4px solid {_darker(BORDER, 0.52)};
            border-right: 4px solid {_darker(BORDER, 0.44)};
            border-radius: 10px;
        }}""")
        _apply_shadow(self._threat_banner, blur=32, offset=8, alpha=140)
        bl = QHBoxLayout(self._threat_banner)
        bl.setContentsMargins(16, 10, 16, 10)
        bl.setSpacing(14)
        tl_hdr = QLabel("THREAT LEVEL")
        tl_hdr.setStyleSheet(
            f"color: {T1}; font-size: 14px; font-weight: 900; letter-spacing: 2px; background: transparent; border: none;"
        )
        bl.addWidget(tl_hdr)
        self._threat_bar = QProgressBar()
        self._threat_bar.setRange(0, 100)
        self._threat_bar.setValue(0)
        self._threat_bar.setTextVisible(False)
        self._threat_bar.setFixedHeight(12)
        self._threat_bar.setStyleSheet(f"""
            QProgressBar {{
                background: {_lighter(PANEL, 0.15)};
                border-top: 2px solid {_darker(PANEL, 0.15)};
                border-left: 2px solid {_darker(PANEL, 0.10)};
                border-bottom: 2px solid {_lighter(PANEL, 0.35)};
                border-right: 2px solid {_lighter(PANEL, 0.30)};
                border-radius: 6px;
            }}
            QProgressBar::chunk {{ background: {INDIGO}; border-radius: 6px; }}
        """)
        bl.addWidget(self._threat_bar, stretch=1)
        self._threat_lbl = QLabel("NO DATA")
        self._threat_lbl.setStyleSheet(
            f"color: {T3}; font-size: 13px; font-weight: bold; min-width: 110px; background: transparent; border: none;"
        )
        bl.addWidget(self._threat_lbl)
        layout.addWidget(self._threat_banner)

        # Verification & Module Execution Audit card
        self._audit_card = QFrame()
        self._audit_card.setStyleSheet(f"""QFrame {{
            background: {CARD};
            border-top: 3px solid #FFFFFF;
            border-left: 3px solid #F8F8F6;
            border-bottom: 3px solid {_darker(BORDER, 0.44)};
            border-right: 3px solid {_darker(BORDER, 0.36)};
            border-radius: 10px;
        }}""")
        _apply_shadow(self._audit_card, blur=20, offset=5, alpha=90)
        al = QVBoxLayout(self._audit_card)
        al.setContentsMargins(16, 12, 16, 12)
        al.setSpacing(6)
        audit_hdr = QLabel("SCAN VERIFICATION & MODULE COVERAGE")
        audit_hdr.setStyleSheet(
            f"color: {T1}; font-size: 12px; font-weight: 900; letter-spacing: 1.5px; "
            f"background: transparent; border: none;"
        )
        al.addWidget(audit_hdr)
        self._audit_ver_lbl = QLabel("No scan data yet.")
        self._audit_ver_lbl.setWordWrap(True)
        self._audit_ver_lbl.setStyleSheet(
            f"color: {T2}; font-size: 13px; font-weight: 600; background: transparent; border: none;"
        )
        al.addWidget(self._audit_ver_lbl)
        self._audit_mod_lbl = QLabel("")
        self._audit_mod_lbl.setWordWrap(True)
        self._audit_mod_lbl.setStyleSheet(
            f"color: {T3}; font-size: 12px; background: transparent; border: none;"
        )
        al.addWidget(self._audit_mod_lbl)
        self._audit_card.setVisible(False)
        layout.addWidget(self._audit_card)

        layout.addStretch()
        self._placeholder = _empty_label("Run a scan to see intelligence overview.")
        layout.addWidget(self._placeholder)
        layout.addStretch()

    def update(self, findings: list, module_audit: dict | None = None):
        self._placeholder.setVisible(False)
        types = [f.type or "" for f in findings]
        sources = [f.source_name or "" for f in findings]

        _SOCIAL_SOURCES = {
            "Twitter",
            "Reddit",
            "GitHub",
            "Sherlock",
            "Instagram",
            "Snapchat",
            "Telegram",
            "Discord",
            "Twitch",
            "LinkedIn",
            "Pinterest",
        }

        social = sum(
            1
            for f in findings
            if (f.source_name or "") in _SOCIAL_SOURCES and (f.type or "") != "sherlock_summary"
        )
        verified_cnt = sum(1 for f in findings if not _is_unverified_finding(f))
        unverified_cnt = sum(1 for f in findings if _is_unverified_finding(f))
        breaches = sum(1 for t in types if "breach" in t or "data_breach" in t)
        pastes = sum(1 for t in types if "paste" in t)
        darkweb = sum(1 for t in types if "dark_web" in t)
        emails = len(
            set(f.value for f in findings if "@" in (f.value or "") and "email" in (f.type or ""))
        )
        phones = len(set(f.value for f in findings if "phone" in (f.type or "")))
        score = _compute_threat_score(findings)

        self._stat_widgets["Total Findings"].setText(str(len(findings)))
        self._stat_widgets["Social Profiles"].setText(str(social))
        self._stat_widgets["Data Breaches"].setText(str(breaches))
        self._stat_widgets["Paste Mentions"].setText(str(pastes))
        self._stat_widgets["Dark Web Hits"].setText(str(darkweb))
        self._stat_widgets["Emails Found"].setText(str(emails))
        self._stat_widgets["Phones Found"].setText(str(phones))
        self._stat_widgets["Threat Score"].setText(str(score))

        # Populate verification & module audit summary
        ver_parts = [f"✓ {verified_cnt} verified finding(s)"]
        if unverified_cnt:
            ver_parts.append(f"⚠ {unverified_cnt} blocked/rate-limited (needs manual check)")
        self._audit_ver_lbl.setText("   ·   ".join(ver_parts))

        if module_audit:
            done_m = sorted(k for k, v in module_audit.items() if v == "done")
            nf_m = sorted(k for k, v in module_audit.items() if v == "not_found")
            skip_m = sorted(k for k, v in module_audit.items() if v == "skipped")
            fail_m = sorted(k for k, v in module_audit.items() if v == "failed")
            lines = []
            if done_m:
                lines.append(f"Found data ({len(done_m)}): {', '.join(done_m)}")
            if nf_m:
                lines.append(f"Checked — no hit ({len(nf_m)}): {', '.join(nf_m)}")
            if skip_m:
                lines.append(f"Skipped / no API key ({len(skip_m)}): {', '.join(skip_m)}")
            if fail_m:
                lines.append(f"Errors ({len(fail_m)}): {', '.join(fail_m)}")
            self._audit_mod_lbl.setText("\n".join(lines))
            self._audit_mod_lbl.setVisible(bool(lines))
        else:
            self._audit_mod_lbl.setText("")
            self._audit_mod_lbl.setVisible(False)
        self._audit_card.setVisible(True)

        self._threat_bar.setValue(score)
        if score >= 70:
            level, color = "CRITICAL", RED
        elif score >= 45:
            level, color = "HIGH", ORANGE
        elif score >= 20:
            level, color = "MEDIUM", AMBER
        else:
            level, color = "LOW", GREEN
        _pct_color = _darker(color, 0.58)
        self._threat_lbl.setText(
            f'<span style="color:{color}; font-size:14px; font-weight:900;">{level}</span>'
            f"&nbsp;&nbsp;"
            f'<span style="color:{_pct_color}; font-size:15px; font-weight:900; letter-spacing:1px;">{score}%</span>'
        )
        self._threat_lbl.setStyleSheet("min-width: 110px; background: transparent; border: none;")
        self._threat_bar.setStyleSheet(f"""
            QProgressBar {{
                background: {_darker(INDIGO, 0.15)};
                border-top: 2px solid {_darker(INDIGO, 0.35)};
                border-left: 2px solid {_darker(INDIGO, 0.30)};
                border-bottom: 2px solid {_lighter(INDIGO, 0.35)};
                border-right: 2px solid {_lighter(INDIGO, 0.30)};
                border-radius: 6px;
            }}
            QProgressBar::chunk {{
                background: #5A7A5E;
                border-top: 2px solid {_lighter("#5A7A5E", 0.30)};
                border-left: 2px solid {_lighter("#5A7A5E", 0.25)};
                border-bottom: 2px solid {_darker("#5A7A5E", 0.35)};
                border-right: 2px solid {_darker("#5A7A5E", 0.30)};
                border-radius: 6px;
            }}
        """)

    def reset(self):
        for lbl in self._stat_widgets.values():
            lbl.setText("—")
        self._threat_bar.setValue(0)
        self._threat_lbl.setText("NO DATA")
        self._threat_lbl.setStyleSheet(
            f"color: {T3}; font-size: 13px; font-weight: bold; min-width: 110px; background: transparent; border: none;"
        )
        self._audit_card.setVisible(False)
        self._audit_ver_lbl.setText("No scan data yet.")
        self._audit_mod_lbl.setText("")
        self._placeholder.setVisible(True)


# ── Main Scan Page ────────────────────────────────────────────────────────────


class _BriefWorkerThread(QThread):
    """Background thread that builds the Intel Brief without blocking the UI.
    Pass suspect_id for a single scan, or suspect_ids for a batch scan.
    """

    brief_ready = pyqtSignal(dict)

    def __init__(self, suspect_id: int | None = None, suspect_ids: list | None = None, parent=None):
        super().__init__(parent)
        self._suspect_id = suspect_id
        self._suspect_ids = suspect_ids

    def run(self):
        try:
            if self._suspect_ids:
                from modules.intelligence_summarizer import build_batch_intel_brief

                brief = build_batch_intel_brief(self._suspect_ids)
            else:
                from modules.intelligence_summarizer import build_intel_brief

                brief = build_intel_brief(self._suspect_id)
            self.brief_ready.emit(brief)
        except Exception:
            self.brief_ready.emit({})


class ScanPage(QWidget):
    image_scan_selected = pyqtSignal(int)  # emits suspect_id for image/image_url suspects
    brief_ready = pyqtSignal(dict)  # emits intel brief dict after scan completes

    def __init__(self, parent=None):
        super().__init__(parent)
        self._thread: _WorkerThread | None = None
        self._brief_thread: _BriefWorkerThread | None = None
        self._current_suspect_id: int | None = None
        self._all_findings: list = []
        self._setup_ui()
        # Load recent scans dropdown after DB is ready
        QTimer.singleShot(300, self._refresh_recent)

    def _setup_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # ── Top toolbar ───────────────────────────────────────────────────
        toolbar = QFrame()
        toolbar.setObjectName("toolbarFrame")
        toolbar.setStyleSheet(
            f"#toolbarFrame {{ background: {SURFACE}; border-bottom: 1px solid {BORDER}; }}"
        )
        toolbar.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        toolbar_layout = QVBoxLayout(toolbar)
        toolbar_layout.setContentsMargins(12, 6, 12, 6)
        toolbar_layout.setSpacing(6)

        # Row 1: search bar + scan/stop
        row1 = QHBoxLayout()
        row1.setSpacing(6)

        # Recent scans dropdown
        self._recent_combo = QComboBox()
        self._recent_combo.setMinimumWidth(140)
        self._recent_combo.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        self._recent_combo.setToolTip("Recent Scans")
        self._recent_combo.addItem("Recent Scans…")
        self._recent_combo.currentIndexChanged.connect(self._on_recent_selected)
        row1.addWidget(self._recent_combo)

        # Type badge
        self._type_badge = QLabel("AUTO")
        self._type_badge.setMinimumWidth(56)
        self._type_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._type_badge.setStyleSheet(
            f"background: {ORANGE}; color: #2A2A2A; font-size: 13px; font-weight: 900; border-radius: 8px; padding: 6px 12px; border-top: 4px solid {_lighter(ORANGE, 0.72)}; border-left: 4px solid {_lighter(ORANGE, 0.65)}; border-bottom: 4px solid {_darker(ORANGE, 0.60)}; border-right: 4px solid {_darker(ORANGE, 0.52)};"
        )
        row1.addWidget(self._type_badge)

        # Search input
        self._search_input = QLineEdit()
        self._search_input.setPlaceholderText("Enter username, email, phone, IP, or domain…")
        self._search_input.setStyleSheet(f"""
            QLineEdit {{
                background: #FFFFFF; color: {T1};
                border-top: 4px solid {_darker(BORDER, 0.46)};
                border-left: 4px solid {_darker(BORDER, 0.38)};
                border-bottom: 4px solid #FFFFFF;
                border-right: 4px solid #F8F8F6;
                border-radius: 10px; padding: 10px 16px; font-size: 15px; font-weight: 900;
            }}
            QLineEdit:focus {{
                border-top: 4px solid {_darker(ORANGE, 0.46)};
                border-left: 4px solid {_darker(ORANGE, 0.38)};
                border-bottom: 4px solid {_lighter(ORANGE, 0.68)};
                border-right: 4px solid {_lighter(ORANGE, 0.60)};
            }}
        """)
        self._search_input.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self._search_input.textChanged.connect(self._on_text_changed)
        self._search_input.returnPressed.connect(self._initiate_scan)
        row1.addWidget(self._search_input, stretch=1)

        # SCAN button
        self._scan_btn = QPushButton("  START SCAN")
        self._scan_btn.setIcon(qta.icon("fa5s.bolt", color="#2C2C2C"))
        self._scan_btn.setIconSize(QSize(18, 18))
        self._scan_btn.setStyleSheet(_BTN_SCAN)
        self._scan_btn.setMinimumHeight(40)
        self._scan_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._scan_btn.clicked.connect(self._initiate_scan)
        _apply_shadow(self._scan_btn, blur=36, offset=10, alpha=155)
        row1.addWidget(self._scan_btn)

        self._stop_btn = QPushButton("  STOP")
        self._stop_btn.setIcon(qta.icon("fa5s.stop", color=RED))
        self._stop_btn.setIconSize(QSize(16, 16))
        self._stop_btn.setStyleSheet(_BTN_STOP)
        self._stop_btn.setMinimumHeight(40)
        self._stop_btn.setVisible(False)
        self._stop_btn.clicked.connect(self._stop_scan)
        row1.addWidget(self._stop_btn)

        self._refresh_btn = QPushButton("")
        self._refresh_btn.setIcon(qta.icon("fa5s.sync-alt", color="#1A1035", scalable=True))
        self._refresh_btn.setIconSize(QSize(20, 20))
        self._refresh_btn.setStyleSheet(_BTN_REFRESH)
        self._refresh_btn.setFixedSize(40, 40)
        self._refresh_btn.setToolTip("Reset to fresh state")
        self._refresh_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._refresh_btn.clicked.connect(self._reset_to_fresh)
        row1.addWidget(self._refresh_btn)

        toolbar_layout.addLayout(row1)

        # Row 2: action buttons
        row2 = QHBoxLayout()
        row2.setSpacing(5)

        for label, tip, slot, fa, bg, hover_bg in [
            ("PDF", "Generate PDF Report", self._export_pdf, "fa5s.file-pdf", HOVER, CARD),
            ("JSON", "Export JSON", self._export_json, "fa5s.file-code", HOVER, CARD),
            ("Preview", "Preview JSON Data", self._preview_json, "fa5s.eye", HOVER, CARD),
            ("Graph", "Relationship Graph", self._open_graph, "fa5s.project-diagram", HOVER, CARD),
            ("Timeline", "View Timeline", self._open_timeline, "fa5s.clock", HOVER, CARD),
            ("Database", "Database Viewer", self._open_db_viewer, "fa5s.database", HOVER, CARD),
            ("Batch", "Batch Scan", self._open_batch, "fa5s.layer-group", HOVER, CARD),
            (
                "Compare",
                "Compare Two Profiles",
                self._open_compare,
                "fa5s.balance-scale",
                HOVER,
                CARD,
            ),
        ]:
            txt = T1
            btn = QPushButton(f"  {label}")
            btn.setIcon(qta.icon(fa, color=txt))
            btn.setIconSize(QSize(16, 16))
            btn.setStyleSheet(f"""
                QPushButton {{
                    background: {bg}; color: {txt}; font-weight: 900;
                    font-size: 13px; border-radius: 10px;
                    padding: 7px 14px;
                    border-top: 4px solid #FFFFFF;
                    border-left: 4px solid #F8F8F6;
                    border-bottom: 4px solid {_darker(SKY, 0.52)};
                    border-right: 4px solid {_darker(SKY, 0.44)};
                }}
                QPushButton:hover {{
                    background: {hover_bg};
                    border-top: 4px solid #FFFFFF;
                    border-left: 4px solid #F8F8F6;
                    border-bottom: 4px solid {_darker(BORDER, 0.52)};
                    border-right: 4px solid {_darker(BORDER, 0.44)};
                }}
                QPushButton:pressed {{
                    background: {_darker(HOVER, 0.10)};
                    border-top: 4px solid {_darker(BORDER, 0.52)};
                    border-left: 4px solid {_darker(BORDER, 0.44)};
                    border-bottom: 4px solid #FFFFFF;
                    border-right: 4px solid #F8F8F6;
                }}
            """)
            btn.setToolTip(tip)
            btn.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
            btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
            btn.clicked.connect(slot)
            _apply_shadow(btn, blur=18, offset=4, alpha=90)
            row2.addWidget(btn)

        toolbar_layout.addLayout(row2)

        root.addWidget(toolbar)

        # ── QSplitter: module status area ↕ results area ─────────────────
        self._splitter = QSplitter(Qt.Orientation.Vertical)
        self._splitter.setHandleWidth(6)
        self._splitter.setStyleSheet(f"""
            QSplitter::handle {{
                background: qlineargradient(x1:0,y1:0,x2:0,y2:1,
                    stop:0 {_lighter(BORDER, 0.45)},
                    stop:0.5 {BORDER},
                    stop:1 {_darker(BORDER, 0.35)});
                border-top: 2px solid {_lighter(BORDER, 0.60)};
                border-bottom: 2px solid {_darker(BORDER, 0.45)};
                image: url(none);
                margin: 0px 4px;
                border-radius: 4px;
            }}
            QSplitter::handle:hover {{
                background: qlineargradient(x1:0,y1:0,x2:0,y2:1,
                    stop:0 {_lighter(PANEL, 0.50)},
                    stop:0.5 {PANEL},
                    stop:1 {_darker(PANEL, 0.35)});
                border-top: 2px solid {_lighter(PANEL, 0.65)};
                border-bottom: 2px solid {_darker(PANEL, 0.45)};
            }}
            QSplitter::handle:pressed {{
                background: qlineargradient(x1:0,y1:0,x2:0,y2:1,
                    stop:0 {_darker(PANEL, 0.35)},
                    stop:0.5 {PANEL},
                    stop:1 {_lighter(PANEL, 0.50)});
                border-top: 2px solid {_darker(PANEL, 0.45)};
                border-bottom: 2px solid {_lighter(PANEL, 0.65)};
            }}
        """)

        # Top section: collapse toggle + module bar + progress + status
        top_section = QWidget()
        top_section.setMinimumHeight(1)  # allow splitter to drag it nearly shut
        top_section.setStyleSheet(f"background: {BG};")
        top_layout = QVBoxLayout(top_section)
        top_layout.setContentsMargins(0, 0, 0, 0)
        top_layout.setSpacing(0)

        # Collapse toggle row
        collapse_row = QHBoxLayout()
        collapse_row.setContentsMargins(12, 3, 12, 0)
        self._collapse_btn = QPushButton("▼  Modules")
        self._collapse_btn.setStyleSheet(f"""
            QPushButton {{
                background: transparent; color: {T1}; border: none;
                font-size: 15px; font-weight: 900; padding: 4px 10px;
                letter-spacing: 1px;
            }}
            QPushButton:hover {{ color: {ORANGE}; }}
        """)
        self._collapse_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._collapse_btn.setCheckable(True)
        self._collapse_btn.clicked.connect(self._toggle_modules)
        collapse_row.addWidget(self._collapse_btn)
        collapse_row.addStretch()
        top_layout.addLayout(collapse_row)

        # Module status grid
        self._module_bar = _ModuleStatusBar()
        self._module_bar.setMinimumHeight(0)
        self._module_bar.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self._module_bar.setStyleSheet(f"background: {BG};")
        top_layout.addWidget(self._module_bar)

        # Progress + status line
        self._progress = QProgressBar()
        self._progress.setRange(0, 0)
        self._progress.setFixedHeight(9)
        self._progress.setTextVisible(False)
        self._progress.setVisible(False)
        self._progress.setStyleSheet(f"""
            QProgressBar {{
                background: {_darker(HOVER, 0.12)};
                border-top: 3px solid {_darker(HOVER, 0.45)};
                border-left: 2px solid {_darker(HOVER, 0.35)};
                border-bottom: 3px solid {_lighter(HOVER, 0.50)};
                border-right: 2px solid {_lighter(HOVER, 0.40)};
                border-radius: 4px;
            }}
            QProgressBar::chunk {{
                background: qlineargradient(x1:0,y1:0,x2:0,y2:1,
                    stop:0 {_lighter(PANEL, 0.35)}, stop:0.5 {PANEL}, stop:1 {_darker(PANEL, 0.35)});
                border-radius: 4px;
            }}
        """)
        top_layout.addWidget(self._progress)

        self._status_lbl = QLabel("  Ready — enter a target and press Start Scan")
        self._status_lbl.setMinimumHeight(0)
        self._status_lbl.setStyleSheet(f"""
            color: {T1}; font-size: 14px; font-family: Consolas; font-weight: 900;
            background: {CARD}; padding: 5px 14px;
            border-top: 3px solid {_darker(BORDER, 0.44)};
            border-left: 3px solid {_darker(BORDER, 0.36)};
            border-bottom: 3px solid #FFFFFF;
            border-right: 3px solid #F8F8F6;
        """)
        top_layout.addWidget(self._status_lbl)

        self._splitter.addWidget(top_section)

        # Bottom section: tab widget (results area)
        self._tab_wrapper = QFrame()
        self._tab_wrapper.setStyleSheet(f"""
            QFrame#tabWrapper {{
                background: {BG};
                border-top: 1px solid {BORDER};
            }}
        """)
        self._tab_wrapper.setObjectName("tabWrapper")
        tw_layout = QVBoxLayout(self._tab_wrapper)
        tw_layout.setContentsMargins(0, 0, 0, 0)
        tw_layout.setSpacing(0)

        self._tabs = QTabWidget()
        self._tabs.setDocumentMode(True)
        _tab_bar = _TabBarWithScroll()
        self._tabs.setTabBar(_tab_bar)
        # Must be called AFTER setTabBar() — setTabBar() resets this flag to True
        self._tabs.setUsesScrollButtons(False)
        self._tabs.tabBar().setExpanding(False)
        self._tabs.tabBar().installEventFilter(self)  # mouse-wheel scrolling
        self._tabs.currentChanged.connect(_tab_bar.sync_from_tab_widget)
        self._tabs.setStyleSheet(f"""
            QTabWidget::pane {{
                background: transparent;
                border: none;
                padding: 2px;
            }}
            QTabWidget > QStackedWidget {{
                background: transparent;
            }}
            QTabWidget > QStackedWidget > QWidget {{
                background: transparent;
            }}
            QTabBar {{
                qproperty-drawBase: 0;
            }}
            QTabBar::tab {{
                background: #889B8B;
                color: #FFFFFF;
                padding: 10px 22px;
                margin-right: 2px;
                border-top: 4px solid {_lighter("#889B8B", 0.65)};
                border-left: 4px solid {_lighter("#889B8B", 0.58)};
                border-bottom: none;
                border-right: 4px solid {_darker("#889B8B", 0.52)};
                border-radius: 8px 8px 0 0;
                font-size: 14px;
                font-weight: 900;
            }}
            QTabBar::tab:selected {{
                background: {CARD};
                color: {T1};
                border-top: 4px solid #FFFFFF;
                border-left: 4px solid #F8F8F6;
                border-bottom: 4px solid {SKY};
                border-right: 4px solid {_darker(BORDER, 0.48)};
                font-weight: 900;
            }}
            QTabBar::tab:hover:!selected {{
                background: {SKY};
                color: #FFFFFF;
                border-top: 4px solid {_lighter(SKY, 0.70)};
                border-left: 4px solid {_lighter(SKY, 0.62)};
                border-right: 4px solid {_darker(SKY, 0.52)};
            }}
            QTabBar QToolButton {{
                max-width: 0px; min-width: 0px; width: 0px;
                max-height: 0px; min-height: 0px; height: 0px;
                padding: 0px; margin: 0px; border: none;
                background: transparent;
            }}
        """)
        tw_layout.addWidget(self._tabs)

        self._splitter.addWidget(self._tab_wrapper)

        # Splitter sizing: top gets less, results get more
        self._splitter.setStretchFactor(0, 0)
        self._splitter.setStretchFactor(1, 1)
        self._splitter.setSizes([240, 560])
        self._splitter.setCollapsible(0, True)
        self._splitter.setCollapsible(1, False)

        root.addWidget(self._splitter, stretch=1)

        # Overview tab
        self._overview_tab = _OverviewTab()
        self._tabs.addTab(self._overview_tab, "📊  Overview")

        # "All Findings" tab (with live search + verification/confidence filter toolbar)
        self._all_container = QWidget()
        self._all_container.setStyleSheet("background: transparent;")
        all_cont_lay = QVBoxLayout(self._all_container)
        all_cont_lay.setContentsMargins(0, 0, 0, 0)
        all_cont_lay.setSpacing(6)

        self._filter_bar = QFrame()
        self._filter_bar.setStyleSheet(f"""
            QFrame {{
                background: {CARD};
                border-bottom: 2px solid {BORDER};
                padding: 4px 8px;
            }}
        """)
        fb_lay = QHBoxLayout(self._filter_bar)
        fb_lay.setContentsMargins(10, 6, 10, 6)
        fb_lay.setSpacing(8)

        self._filter_input = QLineEdit()
        self._filter_input.setPlaceholderText("Filter findings by keyword, platform, or URL…")
        self._filter_input.setClearButtonEnabled(True)
        self._filter_input.setFixedHeight(32)
        self._filter_input.setStyleSheet(f"""
            QLineEdit {{
                background: #FFFFFF; color: {T1}; border: 1px solid {BORDER};
                border-radius: 6px; padding: 4px 10px; font-size: 13px;
            }}
            QLineEdit:focus {{ border: 1.5px solid {SKY}; }}
        """)
        self._filter_input.textChanged.connect(self._apply_findings_filter)
        fb_lay.addWidget(self._filter_input, stretch=1)

        self._active_filter_mode = "all"
        self._filter_buttons: dict[str, QPushButton] = {}
        for fkey, flabel in [
            ("all", "All"),
            ("verified", "✓ Verified"),
            ("needs_check", "⚠ Needs Check"),
            ("high", "High"),
            ("medium", "Medium"),
            ("low", "Low"),
        ]:
            fbtn = QPushButton(flabel)
            fbtn.setCheckable(True)
            fbtn.setChecked(fkey == "all")
            fbtn.setCursor(Qt.CursorShape.PointingHandCursor)
            fbtn.setFixedHeight(30)
            fbtn.setStyleSheet(f"""
                QPushButton {{
                    background: #ECEAE3; color: {T2}; border: 1px solid {BORDER};
                    border-radius: 6px; padding: 2px 10px; font-size: 12px; font-weight: 700;
                }}
                QPushButton:checked {{
                    background: {SKY}; color: #FFFFFF; border: 1px solid {_darker(SKY, 0.25)};
                }}
                QPushButton:hover:!checked {{ background: #E0DDD3; }}
            """)
            fbtn.clicked.connect(lambda _c, k=fkey: self._set_filter_mode(k))
            self._filter_buttons[fkey] = fbtn
            fb_lay.addWidget(fbtn)

        self._filter_count_lbl = QLabel("")
        self._filter_count_lbl.setStyleSheet(
            f"color: {T3}; font-size: 12px; font-weight: 700; padding-left: 4px; background: transparent; border: none;"
        )
        fb_lay.addWidget(self._filter_count_lbl)
        self._filter_bar.setVisible(False)
        all_cont_lay.addWidget(self._filter_bar)

        self._all_scroll, self._all_layout = _make_scroll_area()
        self._all_layout.insertWidget(0, _empty_label("No findings yet."))
        all_cont_lay.addWidget(self._all_scroll, stretch=1)
        self._tabs.addTab(self._all_container, "📋  All Findings")

        self._all_cards: list[CyberCard] = []
        self._module_audit: dict[str, str] = {}

        # Platform-specific tabs (created dynamically when data arrives)
        self._platform_tabs: dict[str, tuple[QScrollArea, QVBoxLayout]] = {}

    # ── Helpers ──────────────────────────────────────────────────────────────

    def _toggle_modules(self, checked: bool):
        self._module_bar.setVisible(not checked)
        self._collapse_btn.setText("▶  Modules" if checked else "▼  Modules")

    def _on_text_changed(self, text: str):
        t = text.strip()
        if not t:
            self._type_badge.setText("AUTO")
            self._type_badge.setStyleSheet(
                f"background: {ORANGE}; color: #2A2A2A; font-size: 13px; font-weight: 900; border-radius: 8px; padding: 6px 12px; border-top: 4px solid {_lighter(ORANGE, 0.72)}; border-left: 4px solid {_lighter(ORANGE, 0.65)}; border-bottom: 4px solid {_darker(ORANGE, 0.60)}; border-right: 4px solid {_darker(ORANGE, 0.52)};"
            )
            return
        detected = Worker._detect_type(t)
        cfg = {
            "email": ("#80A1DB", "#2A2A2A"),
            "phone": ("#98C7A2", "#2A2A2A"),
            "ip": ("#80BADF", "#2A2A2A"),
            "domain": ("#97A396", "#2A2A2A"),
            "username": ("#BFAEDF", "#2A2A2A"),
        }
        bg, fg = cfg.get(detected, (ORANGE, "#2A2A2A"))
        self._type_badge.setText(detected.upper())
        self._type_badge.setStyleSheet(
            f"background: {bg}; color: {fg}; font-size: 12px; font-weight: 900; border-radius: 8px; padding: 5px 10px; border-top: 3px solid {_lighter(bg, 0.50)}; border-left: 3px solid {_lighter(bg, 0.45)}; border-bottom: 3px solid {_darker(bg, 0.40)}; border-right: 3px solid {_darker(bg, 0.35)};"
        )

    def _on_recent_selected(self, index: int):
        if index <= 0:
            return
        suspect_id = self._recent_combo.itemData(index)
        if suspect_id is None:
            return
        self._load_findings_for_suspect(suspect_id)

    def _load_findings_for_suspect(self, suspect_id: int):
        """Query DB for suspect+findings and display them. Batch-aware."""
        try:
            db = SessionLocal()
            suspect = db.query(Suspect).filter(Suspect.id == suspect_id).first()
            if not suspect:
                db.close()
                return
            # Image recon suspects don't belong on the scan page — route them out
            if getattr(suspect, "input_type", "") in ("image", "image_url"):
                db.close()
                self.image_scan_selected.emit(suspect_id)
                return
            batch_id = getattr(suspect, "batch_id", None)
            if batch_id is not None:
                batch_suspects = (
                    db.query(Suspect)
                    .filter(Suspect.batch_id == batch_id)
                    .order_by(Suspect.id)
                    .all()
                )
                all_findings = []
                batch_id_map: dict[int, str] = {}
                batch_suspect_ids: list = []
                for s in batch_suspects:
                    f_list = db.query(Finding).filter(Finding.suspect_id == s.id).all()
                    for f in f_list:
                        db.expunge(f)
                    if f_list:
                        batch_id_map[s.id] = s.input_value
                        batch_suspect_ids.append(s.id)
                    all_findings.extend(f_list)
                db.close()

                self._clear_results()
                self._module_bar.reset_all()
                self._overview_tab.reset()
                self._search_input.setText(batch_suspects[0].input_value if batch_suspects else "")
                self._all_findings = all_findings
                self._batch_id_map = batch_id_map
                self._batch_suspect_ids = batch_suspect_ids
                self._batch_total = len(batch_suspects)
                self._show_batch_results()
                self._status_lbl.setText(
                    f"  Loaded batch: {', '.join(s.input_value for s in batch_suspects)}"
                    f"  ({' · '.join(f'#{s.id}' for s in batch_suspects)}) — {len(all_findings)} findings"
                )
            else:
                findings = db.query(Finding).filter(Finding.suspect_id == suspect_id).all()
                for f in findings:
                    db.expunge(f)
                db.close()

                self._clear_results()
                self._module_bar.reset_all()
                self._overview_tab.reset()
                self._search_input.setText(suspect.input_value)
                self._display_findings(findings)
                self._status_lbl.setText(
                    f"  [ID: {suspect_id}]  Loaded: {suspect.input_value} ({suspect.input_type}) — {len(findings)} findings"
                )
                # Build intel brief for this history load
                sid = self._current_suspect_id
                if sid:
                    self._brief_thread = _BriefWorkerThread(sid)
                    self._brief_thread.brief_ready.connect(self.brief_ready)
                    self._brief_thread.start()
        except Exception:
            pass

    def _refresh_recent(self):
        self._recent_combo.blockSignals(True)
        self._recent_combo.clear()
        self._recent_combo.addItem("Recent Scans…")
        try:
            with SessionLocal() as db:
                suspects = db.query(Suspect).order_by(Suspect.id.desc()).limit(20).all()
                shown_batches: set = set()
                for s in suspects:
                    bid = getattr(s, "batch_id", None)
                    if bid is not None:
                        if bid in shown_batches:
                            continue
                        shown_batches.add(bid)
                        batch_names = [
                            b.input_value
                            for b in reversed(suspects)
                            if getattr(b, "batch_id", None) == bid
                        ]
                        n = len(batch_names)
                        self._recent_combo.addItem(f"[BATCH ×{n}]", userData=s.id)
                    else:
                        import os as _os

                        _label = (
                            _os.path.basename(s.input_value)
                            if s.input_type in ("image", "image_url")
                            else s.input_value
                        )
                        self._recent_combo.addItem(f"#{s.id}  {_label}", userData=s.id)
        except Exception:
            pass
        self._recent_combo.blockSignals(False)

    def _set_filter_mode(self, mode: str):
        self._active_filter_mode = mode
        for k, btn in self._filter_buttons.items():
            btn.setChecked(k == mode)
        self._apply_findings_filter()

    def _apply_findings_filter(self):
        if not hasattr(self, "_all_cards"):
            return
        query = (self._filter_input.text() or "").strip().lower()
        mode = getattr(self, "_active_filter_mode", "all")
        shown = 0
        total = len(self._all_cards)
        for card in self._all_cards:
            matches_query = not query or query in getattr(card, "search_text", "")
            ver = getattr(card, "verification_status", "verified")
            conf = getattr(card, "confidence_level", "low")
            if mode == "all":
                matches_mode = True
            elif mode == "verified":
                matches_mode = ver == "verified"
            elif mode == "needs_check":
                matches_mode = ver in ("rate_limited", "blocked_waf", "unverified_challenge")
            else:
                matches_mode = conf == mode
            visible = matches_query and matches_mode
            card.setVisible(visible)
            if visible:
                shown += 1
        if total:
            self._filter_count_lbl.setText(f"{shown} / {total}")
        else:
            self._filter_count_lbl.setText("")

    def _clear_results(self):
        # Clear All Findings tab
        while self._all_layout.count() > 1:
            item = self._all_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        if hasattr(self, "_all_cards"):
            self._all_cards.clear()
        if hasattr(self, "_filter_bar"):
            self._filter_bar.setVisible(False)
            self._filter_input.clear()
            self._active_filter_mode = "all"
            for k, btn in self._filter_buttons.items():
                btn.setChecked(k == "all")
            self._filter_count_lbl.setText("")
        if hasattr(self, "_module_audit"):
            self._module_audit.clear()

        # Remove platform tabs (keep Overview + All Findings = 2 tabs)
        while self._tabs.count() > 2:
            self._tabs.removeTab(2)
        self._platform_tabs.clear()

    def _initiate_scan(self):
        raw = self._search_input.text().strip()
        if not raw:
            return
        identifier = sanitize_input(raw)
        if not identifier:
            QMessageBox.warning(self, "Invalid Input", "Input contains invalid characters.")
            return

        # Tear down previous thread to prevent stale results
        if self._thread is not None:
            for sig, slot in [
                (self._thread.progress, self._on_progress),
                (self._thread.module_status, self._on_module_status),
                (self._thread.results_ready, self._on_results),
                (self._thread.finished, self._on_finished),
            ]:
                try:
                    sig.disconnect(slot)
                except TypeError:
                    pass
            self._thread.stop()

        self._clear_results()
        self._module_bar.reset_all()
        self._overview_tab.reset()
        self._current_suspect_id = None
        self._all_findings = []
        self._status_lbl.setText(f"  Scanning: {identifier} …")
        self._scan_btn.setEnabled(False)
        self._stop_btn.setVisible(True)
        self._progress.setVisible(True)
        self._tabs.setCurrentIndex(0)  # Show overview while scanning

        self._thread = _WorkerThread(identifier)
        self._thread.progress.connect(self._on_progress)
        self._thread.module_status.connect(self._on_module_status)
        self._thread.results_ready.connect(self._on_results)
        self._thread.finished.connect(self._on_finished)
        self._thread.start()

    def _stop_scan(self):
        if self._thread:
            self._thread.stop()
        self._status_lbl.setText("  Scan stopped by user.")
        self._on_finished()

    def _reset_to_fresh(self):
        # Stop any running scan
        if self._thread is not None:
            for sig, slot in [
                (self._thread.progress, self._on_progress),
                (self._thread.module_status, self._on_module_status),
                (self._thread.results_ready, self._on_results),
                (self._thread.finished, self._on_finished),
            ]:
                try:
                    sig.disconnect(slot)
                except TypeError:
                    pass
            self._thread.stop()
            self._thread = None

        # Clear results using existing helpers
        self._clear_results()
        self._module_bar.reset_all()
        self._overview_tab.reset()

        # Reset input area
        self._search_input.clear()
        self._type_badge.setText("AUTO")
        self._type_badge.setStyleSheet(
            f"background: {ORANGE}; color: #2A2A2A; font-size: 13px; font-weight: 900; "
            f"border-radius: 8px; padding: 6px 12px; "
            f"border-top: 3px solid {_lighter(ORANGE, 0.50)}; border-left: 3px solid {_lighter(ORANGE, 0.45)}; "
            f"border-bottom: 3px solid {_darker(ORANGE, 0.40)}; border-right: 3px solid {_darker(ORANGE, 0.35)};"
        )

        # Reset button / progress states
        self._scan_btn.setEnabled(True)
        self._stop_btn.setVisible(False)
        self._progress.setVisible(False)
        self._status_lbl.setText("  Ready — enter a target and press Start Scan")

        # Reset internal state
        self._current_suspect_id = None
        self._all_findings = []
        self._refresh_recent()

        # Show overview tab
        self._tabs.setCurrentIndex(0)

    def _on_progress(self, msg: str):
        sender = self.sender()
        if sender is not None and sender is not self._thread:
            return
        short = msg.strip()
        if len(short) > 120:
            short = "…" + short[-117:]
        self._status_lbl.setText(f"  {short}")

    def _on_module_status(self, name: str, status: str, msg: str = ""):
        sender = self.sender()
        if sender is not None and sender is not self._thread:
            return
        if hasattr(self, "_module_audit"):
            self._module_audit[name] = status
        self._module_bar.update_module(name, status, msg)

    def _on_results(self, findings: list):
        sender = self.sender()
        if sender is not None and sender is not self._thread:
            return
        self._display_findings(findings)
        self._refresh_recent()
        # Build intel brief in background — _current_suspect_id set by _display_findings
        sid = self._current_suspect_id
        if sid:
            self._brief_thread = _BriefWorkerThread(sid)
            self._brief_thread.brief_ready.connect(self.brief_ready)
            self._brief_thread.start()

    def _display_findings(self, findings: list):
        """Render findings into cards and tabs. Called from signal or direct load."""
        self._all_findings = findings
        if findings:
            self._current_suspect_id = findings[0].suspect_id

        # Clear placeholder in All Findings tab
        while self._all_layout.count() > 1:
            item = self._all_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        if not findings:
            self._all_layout.insertWidget(0, _empty_label("No findings returned for this target."))
            self._status_lbl.setText("  Scan complete — no findings.")
            return

        # Group findings by source
        by_source: dict[str, list] = {}
        for f in findings:
            src = f.source_name or "Unknown"
            by_source.setdefault(src, []).append(f)

        # Conclusion summary at top of All Findings
        identifier = (
            self._search_input.text().strip() if hasattr(self, "_search_input") else "target"
        )
        conclusion_lines, accent = _generate_conclusion(findings, identifier, by_source=by_source)
        self._all_layout.insertWidget(0, _ConclusionWidget(conclusion_lines, accent))

        # All Findings tab
        self._all_cards = []
        for f in findings:
            card = CyberCard(f)
            self._all_cards.append(card)
            self._all_layout.insertWidget(self._all_layout.count() - 1, card)
        if hasattr(self, "_filter_bar"):
            self._filter_bar.setVisible(True)
            self._apply_findings_filter()

        # Per-platform tabs (append at end)
        insert_pos = self._tabs.count()
        for src, src_findings in sorted(by_source.items(), key=lambda x: -len(x[1])):
            if src in ("Unknown",):
                continue
            icon = "🔍"
            for k, v in [
                ("Twitter", "🐦"),
                ("Reddit", "🤖"),
                ("GitHub", "🐙"),
                ("Sherlock", "🔍"),
                ("Instagram", "📸"),
                ("Snapchat", "👻"),
                ("Telegram", "✈️"),
                ("Discord", "🎮"),
                ("Twitch", "🎬"),
                ("LinkedIn", "💼"),
                ("Pinterest", "📌"),
                ("Dark Web", "🕷"),
                ("HIBP", "💀"),
                ("Breach", "💀"),
                ("Paste", "📋"),
                ("Email", "📧"),
                ("Phone", "📱"),
                ("DNS", "🌐"),
                ("WHOIS", "📒"),
                ("Shodan", "🔭"),
                ("ipinfo", "🌍"),
                ("crt.sh", "🔐"),
                ("Normalization", "⚙️"),
                ("Reputation", "📈"),
            ]:
                if k.lower() in src.lower():
                    icon = v
                    break
            scroll, layout = _make_scroll_area()
            n = len(src_findings)
            layout.insertWidget(
                0,
                _TabSummaryWidget(
                    "MODULE SUMMARY",
                    [f"Target:  {identifier}", f"Findings:  {n}"],
                ),
            )
            for f in src_findings:
                card = CyberCard(f)
                layout.insertWidget(layout.count() - 1, card)
            self._platform_tabs[src] = (scroll, layout)
            self._tabs.insertTab(insert_pos, scroll, f"{icon}  {src} ({len(src_findings)})")
            insert_pos += 1

        # Update overview
        self._overview_tab.update(
            findings, module_audit=getattr(self, "_module_audit", None) or None
        )
        sid = self._current_suspect_id or "—"
        verified_n = sum(1 for f in findings if not _is_unverified_finding(f))
        unverified_n = len(findings) - verified_n
        ver_note = f" ({verified_n} verified, {unverified_n} needs check)" if unverified_n else ""
        self._status_lbl.setText(
            f"  [ID: {sid}]  Scan complete — {len(findings)} findings across {len(by_source)} sources{ver_note}."
        )

        # Land on All Findings so the Executive Conclusion + Filter Bar are immediately visible
        self._tabs.setCurrentIndex(1)

    def _on_finished(self):
        sender = self.sender()
        if sender is not None and sender is not self._thread:
            return
        self._scan_btn.setEnabled(True)
        self._stop_btn.setVisible(False)
        self._progress.setVisible(False)

    # ── Exports ──────────────────────────────────────────────────────────────

    def _get_suspect_id(self) -> int | None:
        if self._current_suspect_id:
            return self._current_suspect_id
        try:
            with SessionLocal() as db:
                s = db.query(Suspect).order_by(Suspect.id.desc()).first()
                return s.id if s else None
        except Exception:
            return None

    def _export_pdf(self):
        sid = self._get_suspect_id()
        if not sid:
            QMessageBox.information(self, "No Data", "Run a scan first.")
            return
        try:
            from modules.pdf_report import generate_pdf_report

            path = generate_pdf_report(sid)
            self._open_pdf(path)
        except Exception as e:
            QMessageBox.critical(self, "PDF Error", str(e))

    def _open_pdf(self, path: str):
        try:
            from PyQt6.QtPdf import QPdfDocument
            from PyQt6.QtPdfWidgets import QPdfView

            doc = QPdfDocument(self)
            status = doc.load(path)
            if status != QPdfDocument.Error.None_:
                raise RuntimeError(
                    f"QPdfDocument.load() failed with error={status!r}. "
                    "Check that the PDF file exists and is not corrupted."
                )
            dlg = QDialog(self)
            dlg.setWindowTitle(f"PDF Report — {os.path.basename(path)}")
            _scr = self.screen().availableGeometry()
            dlg.resize(int(_scr.width() * 0.80), int(_scr.height() * 0.85))
            dlg.move(
                _scr.x() + (_scr.width() - dlg.width()) // 2,
                _scr.y() + (_scr.height() - dlg.height()) // 2,
            )
            dlg.setMinimumSize(640, 440)
            dlg.setStyleSheet(f"QDialog {{ background: {PANEL}; }}")
            view = QPdfView(dlg)
            view.setDocument(doc)
            view.setPageMode(QPdfView.PageMode.MultiPage)
            view.setZoomMode(QPdfView.ZoomMode.FitToWidth)
            view.setStyleSheet("QPdfView { border: none; }")
            lay = QVBoxLayout(dlg)
            lay.setContentsMargins(8, 8, 8, 8)  # 8px purple border on all sides
            lay.addWidget(view)
            dlg.show()
            _set_titlebar_color(dlg, PANEL)
            dlg.exec()
        except Exception as _pdf_viewer_err:
            import traceback

            _tb = traceback.format_exc()
            print(f"[!] PDF viewer error: {_pdf_viewer_err}\n{_tb}")
            # Fallback: open in system default viewer (Edge / Adobe / Chrome)
            try:
                os.startfile(path)
            except Exception as _sf_err:
                print(f"[!] os.startfile failed: {_sf_err}")
                QMessageBox.information(
                    self,
                    "PDF Exported",
                    f"Saved to:\n{path}\n\n(In-app viewer unavailable: {_pdf_viewer_err})",
                )

    def _export_json(self):
        sid = self._get_suspect_id()
        if not sid:
            QMessageBox.information(self, "No Data", "Run a scan first.")
            return
        try:
            from modules.json_exporter import JSONExporter

            path = JSONExporter().export_suspect(sid)

            # Read back to check for filtering note
            import json as _json

            filter_note = ""
            try:
                with open(path, "r", encoding="utf-8") as _jf:
                    _jdata = _json.load(_jf)
                filter_note = _jdata.get("metadata", {}).get("filtering_note", "")
            except Exception:
                pass

            msg = f"Saved to:\n{path}"
            if filter_note:
                msg += f"\n\nNote: {filter_note}"
            QMessageBox.information(self, "JSON Exported", msg)
        except Exception as e:
            QMessageBox.critical(self, "JSON Error", str(e))

    def _preview_json(self):
        """Show a JSON preview dialog for the current suspect."""
        sid = self._get_suspect_id()
        if not sid:
            QMessageBox.information(self, "No Data", "Run a scan first.")
            return
        try:
            import json as _json
            import tempfile

            from modules.json_exporter import JSONExporter

            with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as _tf:
                _tmp = _tf.name
            JSONExporter().export_suspect(sid, output_path=_tmp)

            with open(_tmp, "r", encoding="utf-8") as _jf:
                raw = _jf.read()
            os.unlink(_tmp)

            dlg = QDialog(self)
            dlg.setWindowTitle("JSON Preview")
            _scr = self.screen().availableGeometry()
            dlg.resize(int(_scr.width() * 0.55), int(_scr.height() * 0.70))
            dlg.move(
                _scr.x() + (_scr.width() - dlg.width()) // 2,
                _scr.y() + (_scr.height() - dlg.height()) // 2,
            )
            dlg.setMinimumSize(500, 400)

            from PyQt6.QtWidgets import QPushButton, QTextEdit

            lay = QVBoxLayout(dlg)
            lay.setContentsMargins(12, 12, 12, 12)

            te = QTextEdit()
            te.setReadOnly(True)
            te.setPlainText(raw)
            te.setStyleSheet(
                "font-family: Consolas; font-size: 13px; background: #F5F4F0; color: #2A2A2A; border: 1px solid #D0CCC5; border-radius: 6px;"
            )
            lay.addWidget(te)

            btn = QPushButton("Close")
            btn.setStyleSheet(
                "background: #7B68AE; color: white; padding: 8px 24px; border-radius: 6px; font-weight: bold;"
            )
            btn.clicked.connect(dlg.accept)
            lay.addWidget(btn)

            dlg.show()
            _set_titlebar_color(dlg, PANEL)
            dlg.exec()
        except Exception as e:
            QMessageBox.critical(self, "Preview Error", str(e))

    def _open_graph(self):
        sid = self._get_suspect_id()
        if not sid:
            QMessageBox.information(self, "No Data", "Run a scan first.")
            return
        try:
            import tempfile

            from PyQt6.QtCore import QUrl
            from PyQt6.QtGui import QDesktopServices
            from PyQt6.QtWebEngineCore import QWebEnginePage
            from PyQt6.QtWebEngineWidgets import QWebEngineView

            from modules.graph_generator import generate_graph

            class _ExtLinkPage(QWebEnginePage):
                """Open external URLs in the system browser; keep the graph view intact."""

                def acceptNavigationRequest(self, url, nav_type, is_main_frame):
                    if not url.isLocalFile():
                        QDesktopServices.openUrl(url)
                        return False
                    return super().acceptNavigationRequest(url, nav_type, is_main_frame)

            with tempfile.NamedTemporaryFile(suffix=".html", delete=False) as _tf:
                _tmp = _tf.name
            generate_graph(sid, output_path=_tmp)

            dlg = QDialog(self)
            dlg.setWindowTitle("Relationship Graph")
            _scr = self.screen().availableGeometry()
            dlg.resize(int(_scr.width() * 0.80), int(_scr.height() * 0.85))
            dlg.move(
                _scr.x() + (_scr.width() - dlg.width()) // 2,
                _scr.y() + (_scr.height() - dlg.height()) // 2,
            )
            dlg.setMinimumSize(900, 600)

            lay = QVBoxLayout(dlg)
            lay.setContentsMargins(0, 0, 0, 0)

            view = QWebEngineView()
            view.setPage(_ExtLinkPage(view))
            view.load(QUrl.fromLocalFile(os.path.abspath(_tmp)))
            lay.addWidget(view)

            dlg.show()
            _set_titlebar_color(dlg, PANEL)
            dlg.exec()
        except Exception as e:
            QMessageBox.critical(self, "Graph Error", str(e))
        finally:
            try:
                os.unlink(_tmp)
            except Exception:
                pass

    def _open_timeline(self):
        sid = self._get_suspect_id()
        if not sid:
            QMessageBox.information(self, "No Data", "Run a scan first.")
            return
        try:
            import tempfile

            from PyQt6.QtCore import QUrl
            from PyQt6.QtWebEngineWidgets import QWebEngineView

            from modules.timeline_generator import format_timeline_html

            with tempfile.NamedTemporaryFile(suffix=".html", delete=False) as _tf:
                _tmp = _tf.name
            format_timeline_html(sid, output_path=_tmp)

            dlg = QDialog(self)
            dlg.setWindowTitle("Timeline")
            _scr = self.screen().availableGeometry()
            dlg.resize(int(_scr.width() * 0.80), int(_scr.height() * 0.85))
            dlg.move(
                _scr.x() + (_scr.width() - dlg.width()) // 2,
                _scr.y() + (_scr.height() - dlg.height()) // 2,
            )
            dlg.setMinimumSize(640, 440)

            lay = QVBoxLayout(dlg)
            lay.setContentsMargins(0, 0, 0, 0)

            view = QWebEngineView()
            view.load(QUrl.fromLocalFile(os.path.abspath(_tmp)))
            lay.addWidget(view)

            # Apply purple title bar (DWM — must be called after show)
            dlg.show()
            _set_titlebar_color(dlg, PANEL)
            dlg.exec()
        except Exception as e:
            QMessageBox.critical(self, "Timeline Error", str(e))
        finally:
            try:
                os.unlink(_tmp)
            except Exception:
                pass

    def _open_db_viewer(self):
        try:
            from ui.database_viewer import DatabaseViewerDialog

            dlg = DatabaseViewerDialog(self)
            dlg.exec()
        except Exception as e:
            QMessageBox.critical(self, "DB Viewer Error", str(e))

    def _open_compare(self):
        try:
            from ui.profile_comparison_dialog import ProfileComparisonDialog

            dlg = ProfileComparisonDialog(self)
            dlg.exec()
        except Exception as e:
            QMessageBox.critical(self, "Compare Error", str(e))

    def _open_batch(self):
        try:
            from ui.batch_input_dialog import BatchInputDialog

            dlg = BatchInputDialog(self)
            if dlg.exec() and dlg.identifiers:
                identifiers = dlg.identifiers
                self._clear_results()
                self._module_bar.reset_all()
                self._overview_tab.reset()
                self._all_findings = []
                self._batch_queue = list(identifiers)
                self._batch_total = len(identifiers)
                self._batch_done = 0
                self._batch_suspect_ids = []
                self._batch_id_map: dict[int, str] = {}  # suspect_id → identifier
                self._current_batch_identifier = ""  # identifier for scan in flight
                import time as _time

                self._current_batch_group_id = int(_time.time() * 1000) % (2**31 - 1)
                self._status_lbl.setText(f"  Batch scan: {len(identifiers)} targets queued …")
                self._scan_btn.setEnabled(False)
                self._stop_btn.setVisible(True)
                self._progress.setVisible(True)
                self._run_next_batch()
        except Exception as e:
            QMessageBox.critical(self, "Batch Error", str(e))

    def _run_next_batch(self):
        if not self._batch_queue:
            self._progress.setVisible(False)
            self._stop_btn.setVisible(False)
            self._scan_btn.setEnabled(True)
            self._show_batch_results()
            # Build Intel Brief aggregated across ALL batch suspects
            if self._batch_suspect_ids:
                _bt = _BriefWorkerThread(suspect_ids=list(self._batch_suspect_ids))
                _bt.brief_ready.connect(self.brief_ready)
                _bt.start()
                self._brief_thread = _bt
            return
        item = self._batch_queue.pop(0)
        self._batch_done += 1
        self._status_lbl.setText(
            f"  Batch [{self._batch_done}/{self._batch_total}]: {item['value']} …"
        )
        self._search_input.setText(item["value"])
        identifier = sanitize_input(item["value"])
        if not identifier:
            self._run_next_batch()
            return

        if self._thread is not None:
            for sig, slot in [
                (self._thread.progress, self._on_progress),
                (self._thread.module_status, self._on_module_status),
                (self._thread.results_ready, self._batch_on_results),
                (self._thread.finished, self._on_finished),
            ]:
                try:
                    sig.disconnect(slot)
                except TypeError:
                    pass
            self._thread.stop()

        self._module_bar.reset_all()
        self._current_batch_identifier = identifier
        _allowed = set(item["platforms"]) if item.get("platforms") else None
        self._thread = _WorkerThread(
            identifier, allowed_platforms=_allowed, batch_id=self._current_batch_group_id
        )
        self._thread.progress.connect(self._on_progress)
        self._thread.module_status.connect(self._on_module_status)
        self._thread.results_ready.connect(self._batch_on_results)
        self._thread.finished.connect(self._on_finished)
        self._thread.finished.connect(self._run_next_batch)
        self._thread.start()

    def _batch_on_results(self, findings: list):
        sender = self.sender()
        if sender is not None and sender is not self._thread:
            return
        if findings:
            sid = findings[0].suspect_id
            if sid not in self._batch_suspect_ids:
                self._batch_suspect_ids.append(sid)
            self._batch_id_map[sid] = self._current_batch_identifier
            self._all_findings.extend(findings)

    def _show_batch_results(self):
        findings = self._all_findings
        if not findings:
            self._all_layout.insertWidget(0, _empty_label("No findings returned."))
            self._status_lbl.setText("  Batch complete — no findings.")
            return

        self._current_suspect_id = self._batch_suspect_ids[0] if self._batch_suspect_ids else None

        while self._all_layout.count() > 1:
            item = self._all_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        by_source: dict[str, list] = {}
        for f in findings:
            src = f.source_name or "Unknown"
            by_source.setdefault(src, []).append(f)

        # Batch-aware conclusion
        conclusion_lines, accent = _generate_batch_conclusion(
            findings, self._batch_id_map, self._batch_total
        )
        self._all_layout.insertWidget(0, _ConclusionWidget(conclusion_lines, accent))

        for f in findings:
            card = CyberCard(f)
            self._all_layout.insertWidget(self._all_layout.count() - 1, card)

        # Ordered list of suspect_ids for stable per-target ordering
        _batch_order = list(self._batch_id_map.keys())

        # Per-platform tabs (append at end)
        insert_pos = self._tabs.count()
        for src, src_findings in sorted(by_source.items(), key=lambda x: -len(x[1])):
            if src in ("Unknown",):
                continue
            icon = "🔍"
            for k, v in [
                ("Twitter", "🐦"),
                ("Reddit", "🤖"),
                ("GitHub", "🐙"),
                ("Sherlock", "🔍"),
                ("Instagram", "📸"),
                ("Snapchat", "👻"),
                ("Telegram", "✈️"),
                ("Discord", "🎮"),
                ("Twitch", "🎬"),
                ("LinkedIn", "💼"),
                ("Pinterest", "📌"),
                ("Dark Web", "🕷"),
                ("HIBP", "💀"),
                ("Breach", "💀"),
                ("Paste", "📋"),
                ("Email", "📧"),
                ("Phone", "📱"),
                ("DNS", "🌐"),
                ("WHOIS", "📒"),
                ("Shodan", "🔭"),
                ("ipinfo", "🌍"),
                ("crt.sh", "🔐"),
                ("Normalization", "⚙️"),
                ("Reputation", "📈"),
            ]:
                if k.lower() in src.lower():
                    icon = v
                    break
            scroll, layout = _make_scroll_area()

            # Group by target (batch order)
            by_target: dict[int, list] = {}
            for f in src_findings:
                by_target.setdefault(f.suspect_id, []).append(f)
            sorted_targets = sorted(
                by_target.items(),
                key=lambda x: _batch_order.index(x[0]) if x[0] in _batch_order else 999,
            )

            # Combined module summary at top of tab
            n_active = len(sorted_targets)
            breakdown = "  ·  ".join(
                f"{self._batch_id_map.get(sid, f'ID {sid}')}: {len(tf)}"
                for sid, tf in sorted_targets
            )
            layout.insertWidget(
                0,
                _TabSummaryWidget(
                    "MODULE SUMMARY",
                    [
                        f"Active:      {n_active} of {self._batch_total} targets",
                        f"Breakdown:   {breakdown}",
                        f"Total:       {len(src_findings)} findings",
                    ],
                ),
            )

            # Per-target sections
            for sid, t_findings in sorted_targets:
                label = self._batch_id_map.get(sid, f"ID {sid}")
                target_n = _batch_order.index(sid) + 1 if sid in _batch_order else "?"
                n = len(t_findings)
                layout.insertWidget(
                    layout.count() - 1,
                    _TabSummaryWidget(
                        f"TARGET {target_n}",
                        [f"Identifier:  {label}", f"Findings:  {n}"],
                        accent_color=INDIGO,
                    ),
                )
                for f in t_findings:
                    layout.insertWidget(layout.count() - 1, CyberCard(f))

            self._platform_tabs[src] = (scroll, layout)
            self._tabs.insertTab(insert_pos, scroll, f"{icon}  {src} ({len(src_findings)})")
            insert_pos += 1

        self._overview_tab.update(findings)
        self._status_lbl.setText(
            f"  Batch complete — {len(findings)} findings across {len(by_source)} sources "
            f"from {self._batch_total} targets."
        )
        self._refresh_recent()
        if self._tabs.count() > 2:
            self._tabs.setCurrentIndex(2)


# ── History widget (reusable inside tab or page) ─────────────────────────────


class _HistoryWidget(QWidget):
    scan_selected = pyqtSignal(int)  # emits suspect_id when a card is clicked

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("background: transparent;")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(8)

        hdr_row = QHBoxLayout()
        hdr = QLabel("SCAN HISTORY")
        hdr.setStyleSheet(f"color: {T1}; font-size: 14px; font-weight: 900; letter-spacing: 2px;")
        hdr_row.addWidget(hdr)
        hdr_row.addStretch()
        refresh = QPushButton("↻ Refresh")
        refresh.setStyleSheet(f"""
QPushButton {{
    background: {HOVER}; color: {T1};
    border-top: 3px solid #FFFFFF; border-left: 3px solid #FAFAF8;
    border-bottom: 3px solid {_darker(SKY, 0.35)}; border-right: 3px solid {_darker(SKY, 0.30)};
    border-radius: 10px; font-size: 13px; font-weight: 900; padding: 7px 14px;
}}
QPushButton:hover {{
    background: {CARD}; color: {T1};
    border-top: 3px solid #FFFFFF; border-left: 3px solid #FAFAF8;
    border-bottom: 3px solid {_darker(BORDER, 0.35)}; border-right: 3px solid {_darker(BORDER, 0.30)};
}}
QPushButton:pressed {{
    background: {_darker(CARD, 0.08)};
    border-top: 3px solid {_darker(BORDER, 0.35)}; border-left: 3px solid {_darker(BORDER, 0.30)};
    border-bottom: 3px solid #FFFFFF; border-right: 3px solid #FAFAF8;
}}
""")
        refresh.clicked.connect(self.load)
        hdr_row.addWidget(refresh)
        layout.addLayout(hdr_row)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea { border: none; background: transparent; }")
        self._container = QWidget()
        self._container.setStyleSheet("background: transparent;")
        self._inner = QVBoxLayout(self._container)
        self._inner.setContentsMargins(0, 0, 0, 0)
        self._inner.setSpacing(6)
        self._inner.addStretch()
        scroll.setWidget(self._container)
        layout.addWidget(scroll)
        # Defer initial load so DB is ready after app init
        QTimer.singleShot(200, self.load)

    def load(self):
        while self._inner.count() > 1:
            item = self._inner.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        try:
            from modules.search_history import get_recent_scans

            records = get_recent_scans(limit=50)
        except Exception:
            records = []
        if not records:
            self._inner.insertWidget(0, _empty_label("No scan history yet."))
            return
        # Group batch suspects into single history entries
        from collections import defaultdict

        batch_groups: dict = defaultdict(list)
        for rec in records:
            bid = rec.get("batch_id") if isinstance(rec, dict) else getattr(rec, "batch_id", None)
            if bid is not None:
                batch_groups[bid].append(rec)
        shown_batches: set = set()
        display_records = []
        for rec in records:
            bid = rec.get("batch_id") if isinstance(rec, dict) else getattr(rec, "batch_id", None)
            if bid is not None:
                if bid in shown_batches:
                    continue
                shown_batches.add(bid)
                group = batch_groups[bid]

                def _gv(r, key, default=""):
                    return (
                        r.get(key) if isinstance(r, dict) else getattr(r, key, default)
                    ) or default

                sorted_group = sorted(group, key=lambda r: int(_gv(r, "id", 0) or 0))
                display_records.append(
                    {
                        "id": _gv(sorted_group[0], "id", None),
                        "input_type": "batch",
                        "input_value": ", ".join(_gv(r, "input_value") for r in sorted_group),
                        "created_at": _gv(sorted_group[0], "created_at", None),
                        "findings_count": sum(
                            int(_gv(r, "findings_count", 0) or 0) for r in sorted_group
                        ),
                        "_is_batch": True,
                        "_target_count": len(sorted_group),
                        "_target_ids": [_gv(r, "id", None) for r in sorted_group],
                    }
                )
            else:
                display_records.append(rec)
        for rec in display_records:
            self._inner.insertWidget(self._inner.count() - 1, self._make_card(rec))

    def _make_card(self, rec) -> QFrame:
        if isinstance(rec, dict):
            sid = rec.get("id", None)
            itype = rec.get("input_type", "") or "scan"
            ival = rec.get("input_value", str(rec))
            count = rec.get("findings_count", 0) or 0
            ts = rec.get("created_at", None)
            is_batch = rec.get("_is_batch", False)
            target_count = rec.get("_target_count", 0) if is_batch else 0
            target_ids = rec.get("_target_ids", []) if is_batch else []
        else:
            sid = getattr(rec, "id", None)
            itype = getattr(rec, "input_type", "") or "scan"
            ival = getattr(rec, "input_value", str(rec))
            count = getattr(rec, "findings_count", getattr(rec, "finding_count", 0)) or 0
            ts = getattr(rec, "created_at", None)
            is_batch = False
            target_count = 0
            target_ids = []
        badge_color = SKY if is_batch else INDIGO

        frame = QFrame()
        frame.setCursor(Qt.CursorShape.PointingHandCursor)
        frame.setStyleSheet(f"""QFrame {{
            background: {CARD};
            border-top: 2px solid #FFFFFF;
            border-left: 4px solid {SKY};
            border-bottom: 3px solid {_darker(BORDER, 0.30)};
            border-right: 2px solid {_darker(BORDER, 0.25)};
            border-radius: 8px;
        }}
        QFrame:hover {{
            background: {INDIGO};
            border-top: 2px solid {_lighter(INDIGO, 0.55)};
            border-left: 6px solid {PANEL};
            border-bottom: 3px solid {_darker(INDIGO, 0.30)};
            border-right: 2px solid {_darker(INDIGO, 0.20)};
        }}""")
        frame.setProperty("suspect_id", sid)
        frame.mousePressEvent = lambda event, s=sid: self._on_card_clicked(s)
        layout = QHBoxLayout(frame)
        layout.setContentsMargins(12, 10, 12, 10)

        t_badge = QLabel(itype.upper())
        t_badge.setMinimumWidth(60)
        t_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        t_badge.setStyleSheet(
            f"background: {badge_color}; color: #2A2A2A; font-size: 10px; font-weight: bold; border-radius: 3px; padding: 3px 6px;"
        )
        layout.addWidget(t_badge)

        if is_batch:
            ids_str = "  " + "  ·  ".join(f"#{i}" for i in target_ids if i) if target_ids else ""
            sid_lbl = QLabel(f"{target_count} targets{ids_str}")
        else:
            sid_lbl = QLabel(f"#{sid}" if sid else "—")
        sid_lbl.setStyleSheet(
            f"color: {T3}; font-size: 11px; font-family: Consolas; padding: 0 4px;"
        )
        layout.addWidget(sid_lbl)

        id_lbl = QLabel(ival)
        id_lbl.setStyleSheet(
            f"color: {T1}; font-size: 13px; font-weight: bold; font-family: Consolas;"
        )
        layout.addWidget(id_lbl, stretch=1)

        count_lbl = QLabel(f"{count} findings")
        count_lbl.setStyleSheet(f"color: {GREEN}; font-size: 12px; font-family: Consolas;")
        layout.addWidget(count_lbl)
        layout.addSpacing(12)
        ts_lbl = QLabel(ts.strftime("%Y-%m-%d  %H:%M") if ts else "—")
        ts_lbl.setStyleSheet(f"color: {T3}; font-size: 12px; font-family: Consolas;")
        layout.addWidget(ts_lbl)
        return frame

    def _on_card_clicked(self, suspect_id):
        if suspect_id is not None:
            self.scan_selected.emit(suspect_id)

    def eventFilter(self, obj, event):
        """Allow mouse-wheel scrolling through tabs."""
        if obj is self._tabs.tabBar() and event.type() == event.Type.Wheel:
            delta = event.angleDelta().y()
            current = self._tabs.currentIndex()
            if delta < 0 and current < self._tabs.count() - 1:
                self._tabs.setCurrentIndex(current + 1)
            elif delta > 0 and current > 0:
                self._tabs.setCurrentIndex(current - 1)
            return True
        return super().eventFilter(obj, event)


# ── History page (full page in stacked widget) ───────────────────────────────


class _HistoryPage(QWidget):
    scan_selected = pyqtSignal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self._history = _HistoryWidget()
        self._history.scan_selected.connect(self.scan_selected)
        layout.addWidget(self._history)


# ── Settings page ─────────────────────────────────────────────────────────────


class _SettingsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(8)
        hdr = QLabel("SETTINGS")
        hdr.setStyleSheet(f"color: {T1}; font-size: 14px; font-weight: 900; letter-spacing: 2px;")
        layout.addWidget(hdr)
        sep = QFrame()
        sep.setFrameShape(QFrame.Shape.HLine)
        sep.setStyleSheet(f"color: {BORDER};")
        layout.addWidget(sep)

        tabs = QTabWidget()
        tabs.setStyleSheet(f"""
            QTabWidget::pane {{
                border-top: 2px solid {BORDER};
                background: transparent;
            }}
            QTabBar::tab {{
                background: {CARD}; color: {T1}; font-weight: 900; font-size: 13px;
                padding: 10px 24px;
                border-top: 3px solid {_lighter(BORDER, 0.20)};
                border-left: 3px solid {_lighter(BORDER, 0.15)};
                border-right: 3px solid {_darker(BORDER, 0.35)};
                border-bottom: none;
                border-top-left-radius: 8px; border-top-right-radius: 8px;
                margin-right: 2px;
            }}
            QTabBar::tab:selected {{
                background: {BG}; color: {T1};
                border-top: 4px solid {PANEL};
                border-left: 3px solid {_lighter(PANEL, 0.30)};
                border-right: 3px solid {_darker(PANEL, 0.40)};
            }}
            QTabBar::tab:hover:!selected {{
                background: {INDIGO};
            }}
        """)

        try:
            from ui.settings_panel import SettingsPanel

            tabs.addTab(SettingsPanel(), "  Configuration")
        except ImportError:
            placeholder = QWidget()
            QVBoxLayout(placeholder).addWidget(
                _empty_label("Edit config.ini directly to configure API keys.")
            )
            tabs.addTab(placeholder, "  Configuration")

        try:
            from app.auth import is_admin

            if is_admin():
                from ui.user_management_panel import UserManagementPanel

                tabs.addTab(UserManagementPanel(), "  Users")
        except Exception:
            pass

        layout.addWidget(tabs, stretch=1)


# ── Reports page ──────────────────────────────────────────────────────────────


class _ReportsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(10)
        hdr = QLabel("REPORTS & EXPORTS")
        hdr.setStyleSheet(f"color: {T1}; font-size: 14px; font-weight: 900; letter-spacing: 2px;")
        layout.addWidget(hdr)
        sep = QFrame()
        sep.setFrameShape(QFrame.Shape.HLine)
        sep.setStyleSheet(f"color: {BORDER};")
        layout.addWidget(sep)
        _BTN_REPORTS = f"""
QPushButton {{
    background: {HOVER}; color: {T1};
    border-top: 3px solid #FFFFFF; border-left: 3px solid #FAFAF8;
    border-bottom: 3px solid {_darker(SKY, 0.35)}; border-right: 3px solid {_darker(SKY, 0.30)};
    border-radius: 10px; font-size: 13px; font-weight: 900; padding: 7px 14px;
}}
QPushButton:hover {{
    background: {CARD}; color: {T1};
    border-top: 3px solid #FFFFFF; border-left: 3px solid #FAFAF8;
    border-bottom: 3px solid {_darker(BORDER, 0.35)}; border-right: 3px solid {_darker(BORDER, 0.30)};
}}
QPushButton:pressed {{
    background: {_darker(HOVER, 0.08)};
    border-top: 3px solid {_darker(BORDER, 0.35)}; border-left: 3px solid {_darker(BORDER, 0.30)};
    border-bottom: 3px solid #FFFFFF; border-right: 3px solid #FAFAF8;
}}
"""
        for label, path in [
            ("📂  PDF Reports", "reports/"),
            ("📂  JSON Exports", "json_exports/"),
            ("📂  Sherlock Cache", "exports/sherlock/"),
        ]:
            btn = QPushButton(label)
            btn.setStyleSheet(_BTN_REPORTS)
            btn.setMinimumHeight(38)
            btn.clicked.connect(lambda _, p=path: self._open(p))
            layout.addWidget(btn)
        layout.addStretch()

    def _open(self, p):
        abs_path = os.path.abspath(p)
        os.makedirs(abs_path, exist_ok=True)
        os.startfile(abs_path)


# ── Merged Header Bar (replaces TopBar + NavBar) ─────────────────────────────


class _HeaderBar(QWidget):
    page_changed = pyqtSignal(str)
    logout_requested = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedHeight(46)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        # Use QPalette for background — immune to parent CSS cascade
        self.setAutoFillBackground(True)
        pal = self.palette()
        pal.setColor(pal.ColorRole.Window, QColor(PANEL))
        self.setPalette(pal)
        self.setStyleSheet(f"border-bottom: 2px solid {_darker(PANEL, 0.30)};")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(16, 0, 16, 0)
        layout.setSpacing(0)

        # ── User badge (profile icon → expands on hover) ─────────────
        from app.auth import get_session

        _s = get_session()
        _badge_full = (
            f"  {_s['display_name']}  ·  {_s['role'].capitalize()}  " if _s else "  Unknown  "
        )
        _badge_style = f"""
            background: {_darker(INDIGO, 0.10)};
            color: {T1};
            font-size: 13px; font-weight: 900; font-family: Consolas;
            border-top: 2px solid {_lighter(INDIGO, 0.35)};
            border-left: 2px solid {_lighter(INDIGO, 0.30)};
            border-bottom: 2px solid {_darker(INDIGO, 0.35)};
            border-right: 2px solid {_darker(INDIGO, 0.30)};
            border-radius: 5px; padding: 5px 8px;
        """

        self._user_badge = QPushButton()
        self._user_badge.setIcon(qta.icon("fa5s.user-circle", color=T1))
        self._user_badge.setIconSize(QSize(18, 18))
        self._user_badge.setText("")
        self._user_badge.setStyleSheet(
            f"QPushButton {{ {_badge_style} }}"
            f"QPushButton:hover {{ background: {_darker(INDIGO, 0.02)}; }}"
        )
        self._user_badge.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._user_badge.setToolTip(_badge_full.strip())
        self._user_badge.setFixedHeight(28)
        self._user_badge.clicked.connect(self._open_account)

        # Measure collapsed (icon-only) and expanded (icon + text) widths
        self._user_badge.setText("")
        self._user_badge.adjustSize()
        _badge_collapsed_w = self._user_badge.sizeHint().width() + 4
        self._user_badge.setText(_badge_full)
        self._user_badge.adjustSize()
        _badge_expanded_w = self._user_badge.sizeHint().width() + 4
        self._user_badge.setText("")  # start collapsed

        self._user_badge.setFixedWidth(_badge_collapsed_w)
        self._user_badge._collapsed_w = _badge_collapsed_w
        self._user_badge._expanded_w = _badge_expanded_w
        self._user_badge._full_text = _badge_full
        self._user_badge._anim = QPropertyAnimation(self._user_badge, QByteArray(b"minimumWidth"))
        self._user_badge._anim.setDuration(200)
        self._user_badge._anim.setEasingCurve(QEasingCurve.Type.InOutCubic)
        self._user_badge._anim2 = QPropertyAnimation(self._user_badge, QByteArray(b"maximumWidth"))
        self._user_badge._anim2.setDuration(200)
        self._user_badge._anim2.setEasingCurve(QEasingCurve.Type.InOutCubic)

        def _badge_enter(event, btn=self._user_badge):
            btn.setText(btn._full_text)
            btn._anim.stop()
            btn._anim2.stop()
            try:
                btn._anim.finished.disconnect()
            except TypeError:
                pass
            btn._anim.setStartValue(btn.width())
            btn._anim.setEndValue(btn._expanded_w)
            btn._anim2.setStartValue(btn.width())
            btn._anim2.setEndValue(btn._expanded_w)
            btn._anim.start()
            btn._anim2.start()

        def _badge_leave(event, btn=self._user_badge):
            btn._anim.stop()
            btn._anim2.stop()
            try:
                btn._anim.finished.disconnect()
            except TypeError:
                pass
            btn._anim.setStartValue(btn.width())
            btn._anim.setEndValue(btn._collapsed_w)
            btn._anim2.setStartValue(btn.width())
            btn._anim2.setEndValue(btn._collapsed_w)

            def _clear_text():
                if btn.width() <= btn._collapsed_w + 2:
                    btn.setText("")

            btn._anim.finished.connect(_clear_text)
            btn._anim.start()
            btn._anim2.start()

        self._user_badge.enterEvent = _badge_enter
        self._user_badge.leaveEvent = _badge_leave
        layout.addWidget(self._user_badge)

        layout.addSpacing(24)

        # Nav buttons
        self._btns: dict[str, QPushButton] = {}
        nav = [
            ("  Scan", "scan", "fa5s.crosshairs", "#E85D3A"),
            ("  History", "history", "fa5s.history", "#2E9E6B"),
            ("  Reports", "reports", "fa5s.chart-bar", "#D4A025"),
            ("  Img Recon", "img_recon", "fa5s.images", "#6B8A70"),
            ("  Intel Brief", "intel_brief", "fa5s.file-alt", "#7B68AE"),
            ("  Settings", "settings", "fa5s.cog", "#B8707C"),
        ]
        for label, key, fa, icon_color in nav:
            btn = QPushButton(label)
            btn.setIcon(qta.icon(fa, color=icon_color))
            btn.setIconSize(QSize(16, 16))
            btn.setCheckable(True)
            btn.setStyleSheet(f"""
                QPushButton {{ background: transparent; color: {T1}; border: none; border-radius: 0;
                              padding: 10px 26px; font-size: 14px; font-weight: 900; }}
                QPushButton:hover {{
                    background: {_lighter(PANEL, 0.15)}; color: {T1};
                    border-top: 2px solid {_lighter(PANEL, 0.30)};
                    border-left: 2px solid {_lighter(PANEL, 0.25)};
                    border-bottom: 2px solid {_darker(PANEL, 0.25)};
                    border-right: 2px solid {_darker(PANEL, 0.20)};
                    border-radius: 6px;
                    padding: 8px 24px;
                }}
                QPushButton:checked {{
                    background: {INDIGO}; color: {T1}; font-weight: 900;
                    border-top: 3px solid {_lighter(INDIGO, 0.50)};
                    border-left: 3px solid {_lighter(INDIGO, 0.45)};
                    border-bottom: 3px solid {ORANGE};
                    border-right: 3px solid {_darker(INDIGO, 0.35)};
                    border-radius: 6px;
                    padding: 7px 23px;
                }}
                QPushButton:checked:pressed {{
                    border-top: 3px solid {_darker(INDIGO, 0.35)};
                    border-left: 3px solid {_darker(INDIGO, 0.30)};
                    border-bottom: 3px solid {_lighter(INDIGO, 0.50)};
                    border-right: 3px solid {_lighter(INDIGO, 0.45)};
                }}
            """)
            btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
            btn.clicked.connect(lambda _, k=key: self._activate(k))
            self._btns[key] = btn
            layout.addWidget(btn)

        layout.addStretch()

        # ── Logs button ──────────────────────────────────────────────
        self._log_btn = QPushButton()
        self._log_btn.setIcon(qta.icon("fa5s.clipboard-list", color="#7A5A1E"))
        self._log_btn.setIconSize(QSize(16, 16))
        self._log_btn.setToolTip("View Application Logs")
        self._log_btn.setFixedSize(34, 28)
        self._log_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._log_btn.setStyleSheet(f"""
            QPushButton {{
                background: {_lighter(AMBER, 0.45)};
                border-top: 3px solid {_lighter(AMBER, 0.65)};
                border-left: 3px solid {_lighter(AMBER, 0.60)};
                border-bottom: 3px solid {_darker(AMBER, 0.35)};
                border-right: 3px solid {_darker(AMBER, 0.30)};
                border-radius: 6px;
            }}
            QPushButton:hover {{
                background: {AMBER};
                border-top: 3px solid {_lighter(AMBER, 0.50)};
                border-left: 3px solid {_lighter(AMBER, 0.45)};
                border-bottom: 3px solid {_darker(AMBER, 0.45)};
                border-right: 3px solid {_darker(AMBER, 0.40)};
            }}
            QPushButton:pressed {{
                background: {_darker(AMBER, 0.10)};
                border-top: 3px solid {_darker(AMBER, 0.40)};
                border-left: 3px solid {_darker(AMBER, 0.35)};
                border-bottom: 3px solid {_lighter(AMBER, 0.60)};
                border-right: 3px solid {_lighter(AMBER, 0.55)};
            }}
        """)
        layout.addWidget(self._log_btn)
        layout.addSpacing(6)

        # ── Sign out button (compact icon → expands on hover) ────────
        self._logout_btn = QPushButton()
        self._logout_btn.setIcon(qta.icon("fa5s.sign-out-alt", color=RED))
        self._logout_btn.setIconSize(QSize(14, 14))
        self._logout_btn.setText("")
        self._logout_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._logout_btn.setToolTip("Sign Out")
        self._logout_btn.setFixedHeight(28)
        _logout_style_base = f"""
            background: {_lighter(RED, 0.70)};
            color: {RED}; font-weight: 900; font-size: 12px;
            border-top: 2px solid {_lighter(RED, 0.75)};
            border-left: 2px solid {_lighter(RED, 0.70)};
            border-bottom: 2px solid {_darker(RED, 0.30)};
            border-right: 2px solid {_darker(RED, 0.25)};
            border-radius: 5px; padding: 5px 8px;
        """
        self._logout_btn.setStyleSheet(
            f"QPushButton {{ {_logout_style_base} }}"
            f"QPushButton:hover {{ background: {_lighter(RED, 0.60)}; }}"
            f"QPushButton:pressed {{ border-top: 2px solid {_darker(RED, 0.30)}; border-bottom: 2px solid {_lighter(RED, 0.75)}; }}"
        )

        # Measure collapsed/expanded
        _logout_text = "  Sign Out"
        self._logout_btn.setText("")
        self._logout_btn.adjustSize()
        _logout_collapsed_w = self._logout_btn.sizeHint().width() + 4
        self._logout_btn.setText(_logout_text)
        self._logout_btn.adjustSize()
        _logout_expanded_w = self._logout_btn.sizeHint().width() + 4
        self._logout_btn.setText("")  # start collapsed

        self._logout_btn.setFixedWidth(_logout_collapsed_w)
        self._logout_btn._collapsed_w = _logout_collapsed_w
        self._logout_btn._expanded_w = _logout_expanded_w
        self._logout_btn._full_text = _logout_text
        self._logout_btn._anim = QPropertyAnimation(self._logout_btn, QByteArray(b"minimumWidth"))
        self._logout_btn._anim.setDuration(200)
        self._logout_btn._anim.setEasingCurve(QEasingCurve.Type.InOutCubic)
        self._logout_btn._anim2 = QPropertyAnimation(self._logout_btn, QByteArray(b"maximumWidth"))
        self._logout_btn._anim2.setDuration(200)
        self._logout_btn._anim2.setEasingCurve(QEasingCurve.Type.InOutCubic)

        def _logout_enter(event, btn=self._logout_btn):
            btn.setText(btn._full_text)
            btn._anim.stop()
            btn._anim2.stop()
            try:
                btn._anim.finished.disconnect()
            except TypeError:
                pass
            btn._anim.setStartValue(btn.width())
            btn._anim.setEndValue(btn._expanded_w)
            btn._anim2.setStartValue(btn.width())
            btn._anim2.setEndValue(btn._expanded_w)
            btn._anim.start()
            btn._anim2.start()

        def _logout_leave(event, btn=self._logout_btn):
            btn._anim.stop()
            btn._anim2.stop()
            try:
                btn._anim.finished.disconnect()
            except TypeError:
                pass
            btn._anim.setStartValue(btn.width())
            btn._anim.setEndValue(btn._collapsed_w)
            btn._anim2.setStartValue(btn.width())
            btn._anim2.setEndValue(btn._collapsed_w)

            def _clear_text():
                if btn.width() <= btn._collapsed_w + 2:
                    btn.setText("")

            btn._anim.finished.connect(_clear_text)
            btn._anim.start()
            btn._anim2.start()

        self._logout_btn.enterEvent = _logout_enter
        self._logout_btn.leaveEvent = _logout_leave
        self._logout_btn.clicked.connect(lambda: self.logout_requested.emit())
        layout.addWidget(self._logout_btn)
        layout.addSpacing(10)

        # DB stats badge
        self._db_badge = QLabel("DB: loading...")
        self._db_badge.setStyleSheet(
            f"background: {_darker(SKY, 0.10)}; color: #FFFFFF; font-size: 11px; font-weight: 900; font-family: Consolas; border-top: 2px solid {_lighter(SKY, 0.35)}; border-left: 2px solid {_lighter(SKY, 0.30)}; border-bottom: 2px solid {_darker(SKY, 0.35)}; border-right: 2px solid {_darker(SKY, 0.30)}; border-radius: 5px; padding: 6px 8px;"
        )
        self._db_badge.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
        layout.addWidget(self._db_badge)
        layout.addSpacing(10)

        # Clock
        self._clock = QLabel("00:00:00")
        self._clock.setStyleSheet(
            f"color: #FFFFFF; font-size: 13px; font-weight: 900; font-family: Consolas; background: {_darker(PANEL, 0.12)}; border-top: 3px solid {_lighter(PANEL, 0.40)}; border-left: 3px solid {_lighter(PANEL, 0.35)}; border-bottom: 3px solid {_darker(PANEL, 0.35)}; border-right: 3px solid {_darker(PANEL, 0.30)}; border-radius: 6px; padding: 5px 12px;"
        )
        layout.addWidget(self._clock)

        timer = QTimer(self)
        timer.timeout.connect(lambda: self._clock.setText(datetime.now().strftime("%H:%M:%S")))
        timer.start(1000)
        self._clock.setText(datetime.now().strftime("%H:%M:%S"))

    def _activate(self, key: str):
        for k, b in self._btns.items():
            b.setChecked(k == key)
        self.page_changed.emit(key)

    def set_active(self, key: str):
        self._activate(key)

    def update_db_stats(self, suspects: int, findings: int):
        self._db_badge.setText(f"  {suspects:,} suspects   {findings:,} findings  ")

    def _open_account(self):
        from ui.account_dialog import AccountDialog

        dlg = AccountDialog(parent=self.window())
        dlg.exec()


# ── Border widget (immune to CSS cascade) ─────────────────────────────────────


class _PaintedBG(QWidget):
    """Widget that paints a solid fill in paintEvent — CSS cannot override it."""

    def __init__(self, color: str, parent=None):
        super().__init__(parent)
        self._bg = QColor(color)

    def paintEvent(self, event):
        p = QPainter(self)
        p.fillRect(self.rect(), self._bg)
        p.end()


# ── Scrollable Tab Bar ────────────────────────────────────────────────────────


class _TabBarWithScroll(QTabBar):
    """QTabBar with a 3-D purple horizontal scrollbar embedded at its bottom,
    replacing the default left/right scroll buttons entirely."""

    _SB_H = 14  # scrollbar strip height in pixels (taller for easier grab)
    _SMOOTH = 20  # sub-steps per tab index — makes dragging feel silky-smooth

    # Track: very light PANEL-tinted purple (mirrors the threat-bar background).
    # Handle: solid INDIGO gradient — matches the threat progress-bar fill color.
    _SB_STYLE = f"""
        QScrollBar:horizontal {{
            background: {_lighter(PANEL, 0.15)};
            height: {_SB_H}px;
            border-radius: 6px;
            border-top:    2px solid {_lighter(PANEL, 0.35)};
            border-left:   2px solid {_lighter(PANEL, 0.30)};
            border-bottom: 2px solid {_darker(PANEL, 0.28)};
            border-right:  2px solid {_darker(PANEL, 0.22)};
            margin: 0px;
        }}
        QScrollBar::handle:horizontal {{
            background: qlineargradient(x1:0,y1:0,x2:0,y2:1,
                stop:0.00 {_lighter(INDIGO, 0.38)},
                stop:0.40 {INDIGO},
                stop:1.00 {_darker(INDIGO, 0.32)});
            border-radius: 5px;
            min-width: 48px;
            border-top:    2px solid {_lighter(INDIGO, 0.62)};
            border-left:   2px solid {_lighter(INDIGO, 0.55)};
            border-bottom: 2px solid {_darker(INDIGO, 0.40)};
            border-right:  2px solid {_darker(INDIGO, 0.34)};
        }}
        QScrollBar::handle:horizontal:hover {{
            background: qlineargradient(x1:0,y1:0,x2:0,y2:1,
                stop:0.00 {_lighter(INDIGO, 0.55)},
                stop:0.45 {_lighter(INDIGO, 0.18)},
                stop:1.00 {_darker(INDIGO, 0.22)});
        }}
        QScrollBar::handle:horizontal:pressed {{
            background: qlineargradient(x1:0,y1:0,x2:0,y2:1,
                stop:0.00 {_darker(INDIGO, 0.32)},
                stop:0.55 {INDIGO},
                stop:1.00 {_lighter(INDIGO, 0.38)});
            border-top:    2px solid {_darker(INDIGO, 0.40)};
            border-left:   2px solid {_darker(INDIGO, 0.34)};
            border-bottom: 2px solid {_lighter(INDIGO, 0.62)};
            border-right:  2px solid {_lighter(INDIGO, 0.55)};
        }}
        QScrollBar::add-line:horizontal,
        QScrollBar::sub-line:horizontal {{
            width: 0; height: 0; background: transparent; border: none;
        }}
        QScrollBar::add-page:horizontal,
        QScrollBar::sub-page:horizontal {{
            background: transparent;
        }}
    """

    def __init__(self, parent=None):
        super().__init__(parent)
        self._sb = QScrollBar(Qt.Orientation.Horizontal, self)
        self._sb.setSingleStep(1)
        self._sb.setPageStep(self._SMOOTH * 2)
        self._sb.setFixedHeight(self._SB_H)
        self._sb.setStyleSheet(self._SB_STYLE)
        self._sb.hide()
        self._sb.valueChanged.connect(self._on_sb_changed)
        self._syncing = False

    # ── Size hints: reserve extra vertical space for the scrollbar strip ──

    def sizeHint(self):
        sh = super().sizeHint()
        return QSize(sh.width(), sh.height() + self._SB_H)

    def minimumSizeHint(self):
        sh = super().minimumSizeHint()
        return QSize(sh.width(), sh.height() + self._SB_H)

    # ── Geometry management ───────────────────────────────────────────────

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self._reposition_sb()
        self._update_sb()

    def tabLayoutChange(self):
        super().tabLayoutChange()
        self._update_sb()

    def _reposition_sb(self):
        base_h = super().sizeHint().height()
        self._sb.setGeometry(0, base_h, self.width(), self._SB_H)

    # ── Scrollbar state ───────────────────────────────────────────────────

    def _update_sb(self):
        n = self.count()
        if n == 0:
            self._sb.hide()
            return
        total_w = sum(self.tabRect(i).width() for i in range(n))
        if total_w > self.width():
            # Use _SMOOTH sub-steps per tab so dragging feels silky, not jumpy
            self._sb.setRange(0, (n - 1) * self._SMOOTH)
            self._sb.setPageStep(self._SMOOTH * 2)
            self._sb.setSingleStep(1)
            self._sb.show()
        else:
            self._sb.setValue(0)
            self._sb.hide()

    # ── Sync: scrollbar ↔ QTabWidget current index ────────────────────────

    def _on_sb_changed(self, value: int):
        if self._syncing:
            return
        self._syncing = True
        tab_idx = round(value / self._SMOOTH)
        tw = self.parent()
        if tw is not None and hasattr(tw, "setCurrentIndex"):
            tw.setCurrentIndex(tab_idx)
        self._syncing = False

    def sync_from_tab_widget(self, index: int):
        """Slot connected to QTabWidget.currentChanged — keeps scrollbar in sync."""
        if self._syncing:
            return
        self._syncing = True
        self._sb.setValue(index * self._SMOOTH)
        self._syncing = False


# ── Main Window ───────────────────────────────────────────────────────────────


class MainWindow(QMainWindow):
    _BORDER_W = 5
    _BORDER_COLOR = "#7B68AE"  # medium purple border
    logout_confirmed = pyqtSignal()

    def __init__(self):
        super().__init__()
        init_db()
        _init_credential_bridge()
        _init_api_key_bridge()
        self.setWindowTitle("OSINT Profiler v2.0")
        self.setMinimumSize(800, 500)
        self.setStyleSheet(_GLOBAL_CSS)
        self._setup_ui()
        self._refresh_db_stats()
        self.showFullScreen()
        _set_titlebar_color(self, "#7B68AE")
        timer = QTimer(self)
        timer.timeout.connect(self._refresh_db_stats)
        timer.start(15_000)

        # ── Log panel + logout ───────────────────────────────────────
        self._log_panel = None
        self._headerbar._log_btn.clicked.connect(self._toggle_log_panel)
        self._headerbar.logout_requested.connect(self._handle_logout)

    def _setup_ui(self):
        # Outer border
        border_widget = _PaintedBG(self._BORDER_COLOR)
        self.setCentralWidget(border_widget)
        border_lay = QVBoxLayout(border_widget)
        bw = self._BORDER_W
        border_lay.setContentsMargins(bw, bw, bw, bw)
        border_lay.setSpacing(0)

        # Inner content area
        central = QWidget()
        central.setStyleSheet(
            f"background: {BG}; color: {T1}; font-family: 'Segoe UI', 'Consolas', monospace; font-size: 14px; font-weight: 900;"
        )
        border_lay.addWidget(central)

        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # Merged header bar (replaces old TopBar + NavBar)
        self._headerbar = _HeaderBar()
        self._headerbar.page_changed.connect(self._change_page)
        root.addWidget(self._headerbar)

        self._stack = QStackedWidget()

        self._scan_page = ScanPage()
        self._history_page = _HistoryPage()
        self._reports_page = _ReportsPage()
        self._img_recon_page = ImageReconPage()
        self._intel_brief_page = IntelBriefPage()
        self._settings_page = _SettingsPage()

        self._pages = {
            "scan": self._scan_page,
            "history": self._history_page,
            "reports": self._reports_page,
            "img_recon": self._img_recon_page,
            "intel_brief": self._intel_brief_page,
            "settings": self._settings_page,
        }
        for w in [
            self._scan_page,
            self._history_page,
            self._reports_page,
            self._img_recon_page,
            self._intel_brief_page,
            self._settings_page,
        ]:
            self._stack.addWidget(w)

        root.addWidget(self._stack)
        self._headerbar.set_active("scan")

        # Connect history card clicks → load results on scan page
        self._history_page.scan_selected.connect(self._load_scan_from_history)

        # Route image recon suspects from Recent Scans to the Img Recon page
        self._scan_page.image_scan_selected.connect(self._route_image_scan)

        # Auto-navigate to Intel Brief when scan completes
        self._scan_page.brief_ready.connect(self._on_brief_ready)

        # "View Full Results" button on Intel Brief → back to Scan page
        self._intel_brief_page.go_to_full_results.connect(
            lambda: (self._change_page("scan"), self._headerbar.set_active("scan"))
        )

    def _on_brief_ready(self, brief: dict):
        """Called when the intel brief finishes building — load it and auto-navigate."""
        if not brief:
            return
        self._intel_brief_page.load_brief(brief)
        self._change_page("intel_brief")
        self._headerbar.set_active("intel_brief")

    def _load_scan_from_history(self, suspect_id: int):
        """Load a previous scan's results from DB and display on the scan page. Batch-aware."""
        try:
            db = SessionLocal()
            suspect = db.query(Suspect).filter(Suspect.id == suspect_id).first()
            if not suspect:
                db.close()
                return
            # Image recon suspects belong on the Img Recon page, not the scan page
            if getattr(suspect, "input_type", "") in ("image", "image_url"):
                db.close()
                self._route_image_scan(suspect_id)
                return
            batch_id = getattr(suspect, "batch_id", None)
            if batch_id is not None:
                batch_suspects = (
                    db.query(Suspect)
                    .filter(Suspect.batch_id == batch_id)
                    .order_by(Suspect.id)
                    .all()
                )
                all_findings = []
                batch_id_map: dict[int, str] = {}
                batch_suspect_ids: list = []
                for s in batch_suspects:
                    f_list = db.query(Finding).filter(Finding.suspect_id == s.id).all()
                    for f in f_list:
                        db.expunge(f)
                    if f_list:
                        batch_id_map[s.id] = s.input_value
                        batch_suspect_ids.append(s.id)
                    all_findings.extend(f_list)
                db.close()

                self._stack.setCurrentWidget(self._scan_page)
                self._headerbar.set_active("scan")

                sp = self._scan_page
                sp._clear_results()
                sp._module_bar.reset_all()
                sp._overview_tab.reset()
                sp._search_input.setText(batch_suspects[0].input_value if batch_suspects else "")
                sp._all_findings = all_findings
                sp._batch_id_map = batch_id_map
                sp._batch_suspect_ids = batch_suspect_ids
                sp._batch_total = len(batch_suspects)
                sp._show_batch_results()
                sp._status_lbl.setText(
                    f"  Loaded batch: {', '.join(s.input_value for s in batch_suspects)}"
                    f"  ({' · '.join(f'#{s.id}' for s in batch_suspects)}) — {len(all_findings)} findings"
                )
            else:
                findings = db.query(Finding).filter(Finding.suspect_id == suspect_id).all()
                for f in findings:
                    db.expunge(f)
                db.close()

                self._stack.setCurrentWidget(self._scan_page)
                self._headerbar.set_active("scan")

                self._scan_page._clear_results()
                self._scan_page._module_bar.reset_all()
                self._scan_page._overview_tab.reset()
                self._scan_page._search_input.setText(suspect.input_value)
                self._scan_page._display_findings(findings)
                self._scan_page._status_lbl.setText(
                    f"  [ID: {suspect_id}]  Loaded: {suspect.input_value} ({suspect.input_type}) — {len(findings)} findings"
                )
                # Build intel brief for this history load
                _bt = _BriefWorkerThread(suspect_id)
                _bt.brief_ready.connect(self._on_brief_ready)
                _bt.start()
                self._scan_page._brief_thread = _bt
        except Exception:
            pass

    def _route_image_scan(self, suspect_id: int):
        """Navigate to Img Recon page and restore a previously saved image scan."""
        try:
            db = SessionLocal()
            suspect = db.query(Suspect).filter(Suspect.id == suspect_id).first()
            if not suspect:
                db.close()
                return
            findings = db.query(Finding).filter(Finding.suspect_id == suspect_id).all()
            for f in findings:
                db.expunge(f)
            db.close()
            self._stack.setCurrentWidget(self._img_recon_page)
            self._headerbar.set_active("img_recon")
            self._img_recon_page.load_from_db(suspect, findings)
            # Build Intel Brief silently — user stays on Img Recon page
            self._img_brief_thread = _BriefWorkerThread(suspect_id)
            self._img_brief_thread.brief_ready.connect(self._intel_brief_page.load_brief)
            self._img_brief_thread.start()
        except Exception:
            pass

    def _change_page(self, key: str):
        page = self._pages.get(key, self._scan_page)
        self._stack.setCurrentWidget(page)

    def _toggle_log_panel(self):
        if self._log_panel is None:
            from ui.log_viewer_panel import LogViewerPanel

            self._log_panel = LogViewerPanel(parent=self)
        if self._log_panel.isVisible():
            self._log_panel.hide()
        else:
            self._log_panel.show()
            self._log_panel.raise_()

    def _handle_logout(self):
        # Check if scan is running
        try:
            scan_running = not self._scan_page._scan_btn.isEnabled()
        except Exception:
            scan_running = False
        if scan_running:
            r = QMessageBox.question(
                self,
                "Sign Out",
                "A scan is in progress. Signing out will stop it. Continue?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if r == QMessageBox.StandardButton.No:
                return
            try:
                self._scan_page._stop_scan()
            except Exception:
                pass

        r = QMessageBox.question(
            self,
            "Sign Out",
            "Sign out of OSINT Profiler?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if r == QMessageBox.StandardButton.Yes:
            if self._log_panel:
                self._log_panel.close()
            self.logout_confirmed.emit()

    def changeEvent(self, event):
        super().changeEvent(event)
        t = event.type()
        if t == QEvent.Type.WinIdChange or (
            t == QEvent.Type.ActivationChange and self.isActiveWindow()
        ):
            _set_titlebar_color(self, PANEL)

    def keyPressEvent(self, event):
        if event.key() == Qt.Key.Key_Escape:
            if self.isFullScreen():
                self.showMaximized()
            else:
                super().keyPressEvent(event)
        elif event.key() == Qt.Key.Key_F11:
            if self.isFullScreen():
                self.showMaximized()
            else:
                self.showFullScreen()
        else:
            super().keyPressEvent(event)

    def _refresh_db_stats(self):
        try:
            with SessionLocal() as db:
                suspects = db.query(Suspect).count()
                findings = db.query(Finding).count()
            self._headerbar.update_db_stats(suspects, findings)
        except Exception:
            pass
