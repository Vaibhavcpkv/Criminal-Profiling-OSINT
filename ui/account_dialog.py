"""
Account Dialog — OSINT Profiler v2.0
Current user's profile, password change, and 2FA management.
"""

from __future__ import annotations

import io
import sys

import qtawesome as qta
from PyQt6.QtCore import QSize, Qt, QTimer
from PyQt6.QtGui import QColor, QCursor, QPixmap
from PyQt6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from app import auth
from ui.setup_wizard import _STRENGTH_MAP, _score_password, _StrengthBar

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
        import ctypes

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
    border-top: 2px solid #FFFFFF; border-left: 2px solid #F8F8F6;
    border-bottom: 2px solid {_darker(BORDER, 0.52)}; border-right: 2px solid {_darker(BORDER, 0.44)};
    border-radius: 6px; padding: 7px 10px; font-size: 13px; font-weight: 900;
}}
QLineEdit:focus {{
    border-bottom: 2px solid {PANEL}; border-right: 2px solid {_darker(PANEL, 0.30)};
}}
"""

_BTN_PRIMARY = f"""
QPushButton {{
    background: {ORANGE}; color: {T1}; font-weight: 900; font-size: 13px;
    border-top: 2px solid {_lighter(ORANGE, 0.72)}; border-left: 2px solid {_lighter(ORANGE, 0.65)};
    border-bottom: 2px solid {_darker(ORANGE, 0.60)}; border-right: 2px solid {_darker(ORANGE, 0.52)};
    border-radius: 6px; padding: 7px 18px;
}}
QPushButton:hover {{ background: #B07035; }}
QPushButton:disabled {{ background: {BORDER}; color: {T3}; border: 2px solid {BORDER}; }}
"""

_BTN_GREEN = f"""
QPushButton {{
    background: {SURFACE}; color: #FFFFFF; font-weight: 900; font-size: 13px;
    border-top: 2px solid {_lighter(SURFACE, 0.45)}; border-left: 2px solid {_lighter(SURFACE, 0.40)};
    border-bottom: 2px solid {_darker(SURFACE, 0.45)}; border-right: 2px solid {_darker(SURFACE, 0.40)};
    border-radius: 6px; padding: 7px 18px;
}}
QPushButton:hover {{ background: {_darker(SURFACE, 0.10)}; }}
QPushButton:disabled {{ background: {BORDER}; color: {T3}; border: 2px solid {BORDER}; }}
"""

_BTN_DANGER = f"""
QPushButton {{
    background: {_lighter(RED, 0.65)}; color: {RED}; font-weight: 900; font-size: 13px;
    border-top: 2px solid {_lighter(RED, 0.72)}; border-left: 2px solid {_lighter(RED, 0.65)};
    border-bottom: 2px solid {_darker(RED, 0.40)}; border-right: 2px solid {_darker(RED, 0.35)};
    border-radius: 6px; padding: 7px 18px;
}}
QPushButton:hover {{ background: {_lighter(RED, 0.55)}; }}
"""


# ── Section card helper ─────────────────────────────────────────────────────


def _section_card() -> QFrame:
    """Return a styled card frame for grouping a section."""
    card = QFrame()
    card.setStyleSheet(f"""
        QFrame {{
            background: {CARD};
            border-top: 2px solid #FFFFFF;
            border-left: 2px solid #F8F8F6;
            border-bottom: 2px solid {_darker(BORDER, 0.30)};
            border-right: 2px solid {_darker(BORDER, 0.22)};
            border-radius: 8px;
        }}
    """)
    return card


class AccountDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Account Settings")
        self.resize(500, 660)
        self.setMinimumSize(400, 350)

        session = auth.get_session()
        if not session:
            return
        self._user_id = session["user_id"]
        user = auth.get_user_by_id(self._user_id)
        if not user:
            return

        # Inner widget wrapper (background here, not on QDialog)
        inner = QWidget(self)
        inner.setStyleSheet(
            f"background: {BG}; color: {T1}; font-family: 'Segoe UI', 'Consolas', monospace;"
        )

        dlg_lay = QVBoxLayout(self)
        dlg_lay.setContentsMargins(0, 0, 0, 0)
        dlg_lay.addWidget(inner)

        # Scroll area
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setStyleSheet(f"""
            QScrollArea {{ background: transparent; border: none; }}
            QScrollBar:vertical {{
                background: {BG}; width: 8px; border: none; border-radius: 4px;
            }}
            QScrollBar::handle:vertical {{
                background: {BORDER}; border-radius: 4px; min-height: 30px;
            }}
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
        """)

        content = QWidget()
        content.setStyleSheet("background: transparent;")
        root = QVBoxLayout(content)
        root.setContentsMargins(22, 16, 22, 16)
        root.setSpacing(14)

        # ── Section 1: Profile ───────────────────────────────────────────
        sec1 = _section_card()
        s1 = QVBoxLayout(sec1)
        s1.setContentsMargins(16, 12, 16, 14)
        s1.setSpacing(6)

        s1.addWidget(self._hdr("PROFILE"))

        s1.addWidget(self._lbl("Display Name"))
        self._display_name = QLineEdit(user.display_name)
        self._display_name.setStyleSheet(_INPUT_CSS)
        s1.addWidget(self._display_name)

        info_row = QHBoxLayout()
        info_row.setSpacing(4)
        info_row.addWidget(self._info_pill("Username", user.username))
        info_row.addWidget(self._info_pill("Role", user.role.capitalize()))
        login_str = user.last_login.strftime("%b %d %H:%M") if user.last_login else "Never"
        info_row.addWidget(self._info_pill("Last Login", login_str))
        s1.addLayout(info_row)

        save_btn = QPushButton("  Save Changes")
        save_btn.setIcon(qta.icon("fa5s.save", color=T1))
        save_btn.setStyleSheet(_BTN_PRIMARY)
        save_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        save_btn.clicked.connect(self._save_profile)
        s1.addWidget(save_btn)
        root.addWidget(sec1)

        # ── Section 2: Change Password ───────────────────────────────────
        sec2 = _section_card()
        s2 = QVBoxLayout(sec2)
        s2.setContentsMargins(16, 12, 16, 14)
        s2.setSpacing(6)

        s2.addWidget(self._hdr("CHANGE PASSWORD"))

        s2.addWidget(self._lbl("Current Password"))
        pw_row = QHBoxLayout()
        pw_row.setSpacing(4)
        self._cur_pw = QLineEdit()
        self._cur_pw.setEchoMode(QLineEdit.EchoMode.Password)
        self._cur_pw.setStyleSheet(_INPUT_CSS)
        pw_row.addWidget(self._cur_pw)
        toggle = QPushButton()
        toggle.setIcon(qta.icon("fa5s.eye", color=T3))
        toggle.setFixedSize(30, 30)
        toggle.setStyleSheet("background: transparent; border: none;")
        toggle.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        toggle.clicked.connect(lambda: self._toggle_echo(self._cur_pw, toggle))
        pw_row.addWidget(toggle)
        s2.addLayout(pw_row)

        s2.addWidget(self._lbl("New Password"))
        self._new_pw = QLineEdit()
        self._new_pw.setEchoMode(QLineEdit.EchoMode.Password)
        self._new_pw.setStyleSheet(_INPUT_CSS)
        s2.addWidget(self._new_pw)
        self._pw_bar = _StrengthBar()
        self._pw_bar.setFixedHeight(6)
        s2.addWidget(self._pw_bar)

        s2.addWidget(self._lbl("Confirm New Password"))
        self._confirm_pw = QLineEdit()
        self._confirm_pw.setEchoMode(QLineEdit.EchoMode.Password)
        self._confirm_pw.setStyleSheet(_INPUT_CSS)
        s2.addWidget(self._confirm_pw)

        self._pw_status = QLabel("")
        self._pw_status.setStyleSheet(f"color: {RED}; font-size: 11px; font-weight: 900;")
        self._pw_status.setWordWrap(True)
        self._pw_status.hide()
        s2.addWidget(self._pw_status)

        self._change_pw_btn = QPushButton("  Update Password")
        self._change_pw_btn.setIcon(qta.icon("fa5s.key", color=T1))
        self._change_pw_btn.setStyleSheet(_BTN_PRIMARY)
        self._change_pw_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._change_pw_btn.setEnabled(False)
        self._change_pw_btn.clicked.connect(self._change_password)
        s2.addWidget(self._change_pw_btn)

        self._new_pw.textChanged.connect(self._validate_pw)
        self._confirm_pw.textChanged.connect(self._validate_pw)
        root.addWidget(sec2)

        # ── Section 3: Two-Factor Auth ───────────────────────────────────
        sec3 = _section_card()
        s3 = QVBoxLayout(sec3)
        s3.setContentsMargins(16, 12, 16, 14)
        s3.setSpacing(6)

        s3.addWidget(self._hdr("TWO-FACTOR AUTHENTICATION"))

        self._totp_status_lbl = QLabel()
        self._totp_status_lbl.setStyleSheet(f"color: {T1}; font-size: 13px; font-weight: 900;")
        s3.addWidget(self._totp_status_lbl)

        self._totp_btn = QPushButton()
        self._totp_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._totp_btn.clicked.connect(self._toggle_totp)
        s3.addWidget(self._totp_btn)

        # QR area (hidden)
        self._qr_widget = QWidget()
        self._qr_widget.hide()
        qr_lay = QVBoxLayout(self._qr_widget)
        qr_lay.setContentsMargins(0, 6, 0, 0)
        qr_lay.setSpacing(6)
        self._qr_img = QLabel()
        self._qr_img.setAlignment(Qt.AlignmentFlag.AlignCenter)
        qr_lay.addWidget(self._qr_img)
        self._qr_key = QLabel()
        self._qr_key.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._qr_key.setStyleSheet(f"color: {T3}; font-size: 11px; font-family: Consolas;")
        self._qr_key.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        qr_lay.addWidget(self._qr_key)
        self._qr_input = QLineEdit()
        self._qr_input.setPlaceholderText("6-digit code")
        self._qr_input.setMaxLength(6)
        self._qr_input.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._qr_input.setStyleSheet(_INPUT_CSS)
        self._qr_input.setFixedWidth(160)
        qr_lay.addWidget(self._qr_input, alignment=Qt.AlignmentFlag.AlignCenter)
        self._qr_verify_btn = QPushButton("  Verify & Enable")
        self._qr_verify_btn.setStyleSheet(_BTN_GREEN)
        self._qr_verify_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._qr_verify_btn.clicked.connect(self._verify_enable_totp)
        qr_lay.addWidget(self._qr_verify_btn, alignment=Qt.AlignmentFlag.AlignCenter)
        self._qr_status = QLabel("")
        self._qr_status.setStyleSheet(f"color: {RED}; font-size: 11px; font-weight: 900;")
        self._qr_status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._qr_status.hide()
        qr_lay.addWidget(self._qr_status)
        s3.addWidget(self._qr_widget)
        root.addWidget(sec3)

        root.addStretch()

        scroll.setWidget(content)
        inner_lay = QVBoxLayout(inner)
        inner_lay.setContentsMargins(0, 0, 0, 0)
        inner_lay.addWidget(scroll)

        self._user = user
        self._totp_secret = None
        self._refresh_totp_state()
        self._centered = False

    # ── Window events ───────────────────────────────────────────────────

    def showEvent(self, event):
        super().showEvent(event)
        if not self._centered:
            self._centered = True
            QTimer.singleShot(50, lambda: _set_titlebar_color(self))
            geo = self.screen().availableGeometry()
            fg = self.frameGeometry()
            fg.moveCenter(geo.center())
            self.move(fg.topLeft())

    # ── Helpers ──────────────────────────────────────────────────────────

    def _hdr(self, text: str) -> QLabel:
        l = QLabel(text)
        l.setStyleSheet(
            f"color: {T1}; font-size: 13px; font-weight: 900; letter-spacing: 2px; background: transparent; border: none;"
        )
        return l

    def _lbl(self, text: str) -> QLabel:
        l = QLabel(text)
        l.setStyleSheet(
            f"color: {T1}; font-size: 12px; font-weight: 900; margin-top: 2px; background: transparent; border: none;"
        )
        return l

    def _info_pill(self, label: str, value: str) -> QLabel:
        l = QLabel(f"<b>{label}:</b> {value}")
        l.setStyleSheet(
            f"color: {T3}; font-size: 11px; padding: 2px 4px; background: transparent; border: none;"
        )
        return l

    def _toggle_echo(self, field: QLineEdit, btn: QPushButton):
        if field.echoMode() == QLineEdit.EchoMode.Password:
            field.setEchoMode(QLineEdit.EchoMode.Normal)
            btn.setIcon(qta.icon("fa5s.eye-slash", color=T3))
        else:
            field.setEchoMode(QLineEdit.EchoMode.Password)
            btn.setIcon(qta.icon("fa5s.eye", color=T3))

    # ── Profile ──────────────────────────────────────────────────────────

    def _save_profile(self):
        new_name = self._display_name.text().strip()
        if not new_name:
            QMessageBox.warning(self, "Error", "Display name cannot be empty.")
            return
        if auth.update_display_name(self._user_id, new_name):
            QMessageBox.information(self, "Saved", "Display name updated.")
        else:
            QMessageBox.warning(self, "Error", "Failed to save.")

    # ── Password ─────────────────────────────────────────────────────────

    def _validate_pw(self):
        pwd = self._new_pw.text()
        score = _score_password(pwd)
        self._pw_bar.set_score(score)
        self._change_pw_btn.setEnabled(
            len(pwd) >= 8 and score >= 3 and pwd == self._confirm_pw.text()
        )

    def _change_password(self):
        self._pw_status.hide()
        ok, err = auth.change_password(self._user_id, self._cur_pw.text(), self._new_pw.text())
        if ok:
            QMessageBox.information(self, "Success", "Password changed successfully.")
            self._cur_pw.clear()
            self._new_pw.clear()
            self._confirm_pw.clear()
        else:
            self._pw_status.setText(err)
            self._pw_status.show()

    # ── TOTP ─────────────────────────────────────────────────────────────

    def _refresh_totp_state(self):
        user = auth.get_user_by_id(self._user_id)
        if user and user.totp_enabled:
            self._totp_status_lbl.setText("Status: Enabled")
            self._totp_btn.setText("  Disable Two-Factor Authentication")
            self._totp_btn.setStyleSheet(_BTN_DANGER)
            self._qr_widget.hide()
        else:
            self._totp_status_lbl.setText("Status: Disabled")
            self._totp_btn.setText("  Enable Two-Factor Authentication")
            self._totp_btn.setStyleSheet(_BTN_GREEN)
            self._qr_widget.hide()

    def _toggle_totp(self):
        user = auth.get_user_by_id(self._user_id)
        if user and user.totp_enabled:
            self._disable_totp()
        else:
            self._show_enable_totp()

    def _show_enable_totp(self):
        session = auth.get_session()
        if not session:
            return
        self._totp_secret = auth.generate_totp_secret()
        uri = auth.get_totp_uri(session["username"], self._totp_secret)

        try:
            import qrcode

            img = qrcode.make(uri)
            buf = io.BytesIO()
            img.save(buf, format="PNG")
            buf.seek(0)
            pix = QPixmap()
            pix.loadFromData(buf.read())
            self._qr_img.setPixmap(
                pix.scaled(
                    150,
                    150,
                    Qt.AspectRatioMode.KeepAspectRatio,
                    Qt.TransformationMode.SmoothTransformation,
                )
            )
        except Exception as e:
            self._qr_img.setText(f"QR error: {e}")

        self._qr_key.setText(f"Key: {self._totp_secret}")
        self._qr_input.clear()
        self._qr_status.hide()
        self._qr_widget.show()

    def _verify_enable_totp(self):
        code = self._qr_input.text().strip()
        if len(code) != 6 or not code.isdigit():
            self._qr_status.setText("Enter a 6-digit code.")
            self._qr_status.show()
            return

        import pyotp

        if pyotp.TOTP(self._totp_secret).verify(code, valid_window=1):
            auth.enable_totp(self._user_id, self._totp_secret)
            self._qr_widget.hide()
            self._refresh_totp_state()
            QMessageBox.information(
                self, "2FA Enabled", "Two-factor authentication is now enabled."
            )
        else:
            self._qr_status.setText("Incorrect code. Try again.")
            self._qr_status.show()
            self._qr_input.clear()

    def _disable_totp(self):
        from PyQt6.QtWidgets import QInputDialog

        code, ok = QInputDialog.getText(
            self, "Disable 2FA", "Enter your current 6-digit authenticator code to confirm:"
        )
        if not ok or not code.strip():
            return
        user = auth.get_user_by_id(self._user_id)
        if not user or not user.totp_secret:
            return
        import pyotp

        if pyotp.TOTP(user.totp_secret).verify(code.strip(), valid_window=1):
            auth.disable_totp(self._user_id)
            self._refresh_totp_state()
            QMessageBox.information(
                self, "2FA Disabled", "Two-factor authentication has been disabled."
            )
        else:
            QMessageBox.warning(self, "Error", "Incorrect code. 2FA was not disabled.")
