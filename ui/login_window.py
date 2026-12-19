"""
Login Window — OSINT Profiler v2.0
QMainWindow with centered sign-in card, TOTP support, remember username.
"""

from __future__ import annotations

import configparser
import ctypes
import sys
from pathlib import Path

import qtawesome as qta
from PyQt6.QtCore import QEasingCurve, QPoint, QPropertyAnimation, QSize, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QColor, QCursor
from PyQt6.QtWidgets import (
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from app import auth

# ── Palette ──────────────────────────────────────────────────────────────────
BG = "#E0DCD1"
PANEL = "#7B68AE"
CARD = "#F5F4F0"
SURFACE = "#97A396"
ORANGE = "#C58C5A"
RED = "#A04848"
AMBER = "#E0AC73"
GREEN = "#97A396"
INDIGO = "#BFAEDF"
T1 = "#2A2A2A"
T2 = "#3A3A3A"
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


def _set_titlebar_color(widget, hex_color: str = "#7B68AE"):
    if sys.platform != "win32":
        return
    try:
        hwnd = int(widget.winId())
        h = hex_color.lstrip("#")
        r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
        color = ctypes.c_int(r | (g << 8) | (b << 16))
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            hwnd, 35, ctypes.byref(color), ctypes.sizeof(color)
        )
        text_color = ctypes.c_int(0x002A2A2A)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            hwnd, 36, ctypes.byref(text_color), ctypes.sizeof(text_color)
        )
    except Exception:
        pass


_INPUT_CSS = f"""
QLineEdit {{
    background: {CARD}; color: {T1};
    border-top: 3px solid #FFFFFF; border-left: 3px solid #F8F8F6;
    border-bottom: 3px solid {_darker(BORDER, 0.52)}; border-right: 3px solid {_darker(BORDER, 0.44)};
    border-radius: 8px; padding: 10px 14px; font-size: 14px; font-weight: 900;
}}
QLineEdit:focus {{
    border-bottom: 3px solid {PANEL}; border-right: 3px solid {_darker(PANEL, 0.30)};
}}
"""

_BTN_SIGN_IN = f"""
QPushButton {{
    background: {SURFACE}; color: #FFFFFF; font-weight: 900; font-size: 15px;
    border-top: 4px solid {_lighter(SURFACE, 0.45)}; border-left: 4px solid {_lighter(SURFACE, 0.40)};
    border-bottom: 4px solid {_darker(SURFACE, 0.45)}; border-right: 4px solid {_darker(SURFACE, 0.40)};
    border-radius: 10px; padding: 12px 24px;
}}
QPushButton:hover {{ background: {_darker(SURFACE, 0.10)}; }}
QPushButton:pressed {{
    border-top: 4px solid {_darker(SURFACE, 0.45)}; border-left: 4px solid {_darker(SURFACE, 0.40)};
    border-bottom: 4px solid {_lighter(SURFACE, 0.45)}; border-right: 4px solid {_lighter(SURFACE, 0.40)};
}}
QPushButton:disabled {{ background: {BORDER}; color: {T3}; border: 2px solid {BORDER}; }}
"""

_CONFIG_FILE = Path(__file__).resolve().parent.parent / "config.ini"


class LoginWindow(QMainWindow):
    login_success = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("OSINT Profiler — Sign In")
        self.setMinimumSize(900, 650)

        self._auth_result = None
        self._totp_attempts = 0

        # Background on central widget, not the QMainWindow itself
        central = QWidget()
        central.setStyleSheet(
            f"background: {BG}; color: {T1}; font-family: 'Segoe UI', 'Consolas', monospace;"
        )
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # ── Top branding ─────────────────────────────────────────────────
        root.addSpacing(50)
        icon = QLabel()
        icon.setPixmap(qta.icon("fa5s.bolt", color=ORANGE).pixmap(QSize(36, 36)))
        icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        root.addWidget(icon)

        title = QLabel("OSINT PROFILER")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setStyleSheet(f"color: {T1}; font-size: 24px; font-weight: 900; letter-spacing: 5px;")
        root.addWidget(title)

        subtitle = QLabel("v2.0  -  Criminal Intelligence Platform")
        subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        subtitle.setStyleSheet(f"color: {T3}; font-size: 13px; font-weight: bold;")
        root.addWidget(subtitle)
        root.addSpacing(8)

        sep = QFrame()
        sep.setFrameShape(QFrame.Shape.HLine)
        sep.setFixedWidth(360)
        sep.setStyleSheet(f"color: {BORDER};")
        root.addWidget(sep, alignment=Qt.AlignmentFlag.AlignCenter)
        root.addSpacing(24)

        # ── Sign-in card ─────────────────────────────────────────────────
        self._card = QFrame()
        self._card.setFixedWidth(420)
        self._card.setStyleSheet(f"""
            QFrame {{
                background: {CARD};
                border-top: 4px solid #FFFFFF;
                border-left: 4px solid #F8F8F6;
                border-bottom: 4px solid {_darker(BORDER, 0.52)};
                border-right: 4px solid {_darker(BORDER, 0.44)};
                border-radius: 14px;
            }}
        """)
        card_lay = QVBoxLayout(self._card)
        card_lay.setContentsMargins(30, 24, 30, 24)
        card_lay.setSpacing(6)

        card_hdr = QLabel("SIGN IN")
        card_hdr.setStyleSheet(
            f"background: transparent; border: none; color: {T1}; font-size: 16px; font-weight: 900; letter-spacing: 3px;"
        )
        card_lay.addWidget(card_hdr)
        card_sep = QFrame()
        card_sep.setFrameShape(QFrame.Shape.HLine)
        card_sep.setStyleSheet(f"color: {BORDER}; border: none; border-top: 1px solid {BORDER};")
        card_lay.addWidget(card_sep)
        card_lay.addSpacing(8)

        # Username
        lbl_user = QLabel("Username")
        lbl_user.setStyleSheet(
            f"background: transparent; border: none; color: {T1}; font-size: 13px; font-weight: 900;"
        )
        card_lay.addWidget(lbl_user)
        self._username = QLineEdit()
        self._username.setPlaceholderText("Enter your username")
        self._username.setStyleSheet(_INPUT_CSS)
        card_lay.addWidget(self._username)
        card_lay.addSpacing(4)

        # Password
        lbl_pass = QLabel("Password")
        lbl_pass.setStyleSheet(
            f"background: transparent; border: none; color: {T1}; font-size: 13px; font-weight: 900;"
        )
        card_lay.addWidget(lbl_pass)
        pw_row = QHBoxLayout()
        pw_row.setSpacing(4)
        self._password = QLineEdit()
        self._password.setEchoMode(QLineEdit.EchoMode.Password)
        self._password.setPlaceholderText("Enter your password")
        self._password.setStyleSheet(_INPUT_CSS)
        pw_row.addWidget(self._password)
        self._pw_toggle = QPushButton()
        self._pw_toggle.setIcon(qta.icon("fa5s.eye", color=T3))
        self._pw_toggle.setFixedSize(36, 36)
        self._pw_toggle.setStyleSheet("background: transparent; border: none;")
        self._pw_toggle.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._pw_toggle.clicked.connect(self._toggle_pw)
        pw_row.addWidget(self._pw_toggle)
        card_lay.addLayout(pw_row)
        card_lay.addSpacing(4)

        # TOTP field (hidden by default)
        self._totp_container = QWidget()
        self._totp_container.setMaximumHeight(0)
        self._totp_container.setStyleSheet("background: transparent; border: none;")
        totp_lay = QVBoxLayout(self._totp_container)
        totp_lay.setContentsMargins(0, 0, 0, 0)
        totp_lay.setSpacing(4)
        lbl_totp = QLabel("Authenticator Code")
        lbl_totp.setStyleSheet(
            f"background: transparent; border: none; color: {T1}; font-size: 13px; font-weight: 900;"
        )
        totp_lay.addWidget(lbl_totp)
        self._totp_input = QLineEdit()
        self._totp_input.setPlaceholderText("6-digit code")
        self._totp_input.setMaxLength(6)
        self._totp_input.setStyleSheet(_INPUT_CSS)
        self._totp_input.textChanged.connect(self._on_totp_text)
        totp_lay.addWidget(self._totp_input)
        card_lay.addWidget(self._totp_container)

        # Status label
        self._status = QLabel("")
        self._status.setWordWrap(True)
        self._status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._status.setStyleSheet(
            f"background: transparent; border: none; color: {RED}; font-size: 12px; font-weight: 900;"
        )
        self._status.hide()
        card_lay.addWidget(self._status)
        card_lay.addSpacing(8)

        # Sign in button
        self._sign_in_btn = QPushButton("  SIGN IN")
        self._sign_in_btn.setIcon(qta.icon("fa5s.lock", color="#FFFFFF"))
        self._sign_in_btn.setStyleSheet(_BTN_SIGN_IN)
        self._sign_in_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._sign_in_btn.clicked.connect(self._on_sign_in)
        card_lay.addWidget(self._sign_in_btn)
        card_lay.addSpacing(8)

        # Bottom row: remember + forgot
        bottom_row = QHBoxLayout()
        self._remember = QCheckBox("Remember username")
        self._remember.setStyleSheet(
            f"background: transparent; border: none; color: {T3}; font-size: 12px; font-weight: bold;"
        )
        bottom_row.addWidget(self._remember)
        bottom_row.addStretch()
        self._forgot_lbl = QLabel("Forgot Password?")
        self._forgot_lbl.setStyleSheet(
            f"background: transparent; border: none; color: {PANEL}; font-size: 12px; font-weight: 900; text-decoration: underline;"
        )
        self._forgot_lbl.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._forgot_lbl.mousePressEvent = self._on_forgot
        bottom_row.addWidget(self._forgot_lbl)
        card_lay.addLayout(bottom_row)

        root.addWidget(self._card, alignment=Qt.AlignmentFlag.AlignCenter)
        root.addStretch()

        # Footer
        footer = QLabel("OSINT Profiler v2.0  -  Authorized Access Only")
        footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        footer.setStyleSheet(
            f"color: {T3}; font-size: 11px; font-weight: bold; padding-bottom: 16px;"
        )
        root.addWidget(footer)

        # Enter key triggers sign in
        self._username.returnPressed.connect(self._on_sign_in)
        self._password.returnPressed.connect(self._on_sign_in)
        self._totp_input.returnPressed.connect(self._on_sign_in)

        # Load saved username
        self._load_remembered_username()

    # ── Public ───────────────────────────────────────────────────────────

    def clear_password(self):
        self._password.clear()
        self._totp_input.clear()
        self._totp_container.setMaximumHeight(0)
        self._status.hide()
        self._sign_in_btn.setText("  SIGN IN")
        self._sign_in_btn.setEnabled(True)
        self._auth_result = None
        self._totp_attempts = 0

    # ── Private ──────────────────────────────────────────────────────────

    def _toggle_pw(self):
        if self._password.echoMode() == QLineEdit.EchoMode.Password:
            self._password.setEchoMode(QLineEdit.EchoMode.Normal)
            self._pw_toggle.setIcon(qta.icon("fa5s.eye-slash", color=T3))
        else:
            self._password.setEchoMode(QLineEdit.EchoMode.Password)
            self._pw_toggle.setIcon(qta.icon("fa5s.eye", color=T3))

    def _on_sign_in(self):
        if self._auth_result and self._auth_result.needs_totp:
            self._verify_totp()
            return

        username = self._username.text().strip()
        password = self._password.text()

        if not username or not password:
            self._show_error("Please enter username and password.")
            return

        self._sign_in_btn.setEnabled(False)
        self._sign_in_btn.setText("  Authenticating...")

        result = auth.authenticate(username, password)

        if not result.success and not result.needs_totp:
            self._sign_in_btn.setEnabled(True)
            self._sign_in_btn.setText("  SIGN IN")
            self._show_error(result.error)
            self._shake_card()
            return

        if result.success and result.needs_totp:
            self._auth_result = result
            self._totp_attempts = 0
            self._show_totp_field()
            self._show_status("Enter your 6-digit authenticator code", PANEL)
            self._sign_in_btn.setEnabled(True)
            self._sign_in_btn.setText("  VERIFY")
            self._totp_input.setFocus()
            return

        # Full success (no TOTP)
        self._on_login_complete()

    def _verify_totp(self):
        code = self._totp_input.text().strip()
        if len(code) != 6 or not code.isdigit():
            self._show_error("Enter a 6-digit code.")
            return

        if auth.verify_totp(self._auth_result.user, code):
            self._on_login_complete()
        else:
            self._totp_attempts += 1
            if self._totp_attempts >= 3:
                self._totp_container.setMaximumHeight(0)
                self._auth_result = None
                self._sign_in_btn.setText("  SIGN IN")
                self._password.clear()
                self._totp_input.clear()
                self._show_error("Too many incorrect codes. Please re-enter your credentials.")
                self._password.setFocus()
            else:
                remaining = 3 - self._totp_attempts
                self._show_error(f"Invalid code. {remaining} attempt(s) remaining.")
                self._totp_input.clear()
                self._totp_input.setFocus()

    def _on_login_complete(self):
        if self._remember.isChecked():
            self._save_remembered_username(self._username.text().strip())
        else:
            self._save_remembered_username("")
        self.login_success.emit()

    def _on_totp_text(self, text: str):
        if len(text) == 6 and text.isdigit() and self._auth_result and self._auth_result.needs_totp:
            self._verify_totp()

    def _show_totp_field(self):
        anim = QPropertyAnimation(self._totp_container, b"maximumHeight")
        anim.setDuration(150)
        anim.setStartValue(0)
        anim.setEndValue(70)
        anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        anim.start()
        self._totp_anim = anim  # prevent GC

    def _show_error(self, msg: str):
        self._status.setText(msg)
        self._status.setStyleSheet(
            f"background: transparent; border: none; color: {RED}; font-size: 12px; font-weight: 900;"
        )
        self._status.show()

    def _show_status(self, msg: str, color: str):
        self._status.setText(msg)
        self._status.setStyleSheet(
            f"background: transparent; border: none; color: {color}; font-size: 12px; font-weight: 900;"
        )
        self._status.show()

    def _shake_card(self):
        pos = self._card.pos()
        anim = QPropertyAnimation(self._card, b"pos")
        anim.setDuration(200)
        anim.setKeyValueAt(0.0, pos)
        anim.setKeyValueAt(0.25, pos + QPoint(-12, 0))
        anim.setKeyValueAt(0.75, pos + QPoint(12, 0))
        anim.setKeyValueAt(1.0, pos)
        anim.start()
        self._shake_anim = anim  # prevent GC

    def _on_forgot(self, event):
        from PyQt6.QtWidgets import QDialog

        from ui.forgot_password_dialog import ForgotPasswordDialog

        dlg = ForgotPasswordDialog(parent=self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            if dlg.recovered_username:
                self._username.setText(dlg.recovered_username)
            self._show_status("Password reset successfully. Please sign in.", "#4A8040")
            self._password.clear()
            self._password.setFocus()

    def _load_remembered_username(self):
        try:
            cfg = configparser.ConfigParser()
            cfg.read(str(_CONFIG_FILE))
            last = cfg.get("AUTH", "last_username", fallback="")
            if last:
                self._username.setText(last)
                self._remember.setChecked(True)
                self._password.setFocus()
        except Exception:
            pass

    def _save_remembered_username(self, username: str):
        try:
            cfg = configparser.ConfigParser()
            cfg.read(str(_CONFIG_FILE))
            if not cfg.has_section("AUTH"):
                cfg.add_section("AUTH")
            cfg.set("AUTH", "last_username", username)
            with open(str(_CONFIG_FILE), "w") as f:
                cfg.write(f)
        except Exception:
            pass

    def showEvent(self, event):
        super().showEvent(event)
        if not hasattr(self, "_centered"):
            self._centered = True
            screen = self.screen().availableGeometry()
            frame = self.frameGeometry()
            self.move(
                screen.x() + (screen.width() - frame.width()) // 2,
                screen.y() + (screen.height() - frame.height()) // 2,
            )
        QTimer.singleShot(50, lambda: _set_titlebar_color(self, PANEL))

    # Prevent closing with X — require login
    def closeEvent(self, event):
        from PyQt6.QtWidgets import QApplication

        QApplication.quit()
