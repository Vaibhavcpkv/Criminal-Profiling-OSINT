"""
Setup Wizard — First-run admin account creation + optional 2FA.
QDialog, fixed 520x580, 3-page QStackedWidget.
"""

from __future__ import annotations

import ctypes
import io
import re
import sys

import qtawesome as qta
from PyQt6.QtCore import QSize, Qt, QTimer
from PyQt6.QtGui import QColor, QCursor, QFont, QPixmap
from PyQt6.QtWidgets import (
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSizePolicy,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from app import auth

# ── Palette (re-declared to avoid circular imports) ──────────────────────────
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


# ── Shared styles ────────────────────────────────────────────────────────────

_INPUT_CSS = f"""
QLineEdit {{
    background: {CARD}; color: {T1};
    border-top: 3px solid #FFFFFF; border-left: 3px solid #F8F8F6;
    border-bottom: 3px solid {_darker(BORDER, 0.52)}; border-right: 3px solid {_darker(BORDER, 0.44)};
    border-radius: 8px; padding: 8px 12px; font-size: 14px; font-weight: 900;
}}
QLineEdit:focus {{
    border-bottom: 3px solid {PANEL}; border-right: 3px solid {_darker(PANEL, 0.30)};
}}
"""

_COMBO_CSS = f"""
QComboBox {{
    background: {CARD}; color: {T1};
    border-top: 3px solid #FFFFFF; border-left: 3px solid #F8F8F6;
    border-bottom: 3px solid {_darker(BORDER, 0.52)}; border-right: 3px solid {_darker(BORDER, 0.44)};
    border-radius: 8px; padding: 8px 12px; font-size: 13px; font-weight: 900;
}}
QComboBox::drop-down {{ border: none; }}
QComboBox QAbstractItemView {{
    background: {CARD}; color: {T1}; border: 1px solid {BORDER};
    selection-background-color: {INDIGO}; selection-color: {T1};
    font-size: 13px; outline: none;
}}
"""

_BTN_PRIMARY = f"""
QPushButton {{
    background: {ORANGE}; color: {T1}; font-weight: 900; font-size: 14px;
    border-top: 4px solid {_lighter(ORANGE, 0.72)}; border-left: 4px solid {_lighter(ORANGE, 0.65)};
    border-bottom: 4px solid {_darker(ORANGE, 0.60)}; border-right: 4px solid {_darker(ORANGE, 0.52)};
    border-radius: 10px; padding: 10px 24px;
}}
QPushButton:hover {{ background: #B07035; }}
QPushButton:disabled {{ background: {BORDER}; color: {T3}; border: 2px solid {BORDER}; }}
"""

_BTN_SECONDARY = f"""
QPushButton {{
    background: {_lighter(BORDER, 0.20)}; color: {T1}; font-weight: 900; font-size: 14px;
    border-top: 3px solid #FFFFFF; border-left: 3px solid #F8F8F6;
    border-bottom: 3px solid {_darker(BORDER, 0.52)}; border-right: 3px solid {_darker(BORDER, 0.44)};
    border-radius: 10px; padding: 10px 24px;
}}
QPushButton:hover {{ background: {CARD}; }}
"""

_BTN_GREEN = f"""
QPushButton {{
    background: {SURFACE}; color: #FFFFFF; font-weight: 900; font-size: 14px;
    border-top: 4px solid {_lighter(SURFACE, 0.45)}; border-left: 4px solid {_lighter(SURFACE, 0.40)};
    border-bottom: 4px solid {_darker(SURFACE, 0.45)}; border-right: 4px solid {_darker(SURFACE, 0.40)};
    border-radius: 10px; padding: 10px 24px;
}}
QPushButton:hover {{ background: {_darker(SURFACE, 0.10)}; }}
QPushButton:disabled {{ background: {BORDER}; color: {T3}; border: 2px solid {BORDER}; }}
"""

SECURITY_QUESTIONS = [
    "What was the name of your first pet?",
    "What city were you born in?",
    "What was your childhood nickname?",
    "What is your mother's maiden name?",
    "What street did you grow up on?",
    "What was the name of your primary school?",
    "What was the make and model of your first car?",
    "What was the name of your childhood best friend?",
    "What was your favourite subject in school?",
    "What was the name of the hospital where you were born?",
]


def _score_password(pwd: str) -> int:
    s = 0
    if len(pwd) >= 8:
        s += 1
    if len(pwd) >= 12:
        s += 1
    if re.search(r"[A-Z]", pwd):
        s += 1
    if re.search(r"[a-z]", pwd):
        s += 1
    if re.search(r"\d", pwd):
        s += 1
    if re.search(r"[^a-zA-Z0-9]", pwd):
        s += 1
    return s


_STRENGTH_MAP = {
    0: ("Very Weak", RED),
    1: ("Very Weak", RED),
    2: ("Weak", AMBER),
    3: ("Fair", AMBER),
    4: ("Strong", "#6B9E5A"),
    5: ("Very Strong", "#4A8040"),
    6: ("Very Strong", "#4A8040"),
}


class SetupWizard(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("OSINT Profiler — First-Time Setup")
        self.resize(520, 460)
        self.setMinimumSize(400, 350)
        self.setMaximumSize(1200, 900)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

        self._created_user = None

        # Wrapper layout on dialog itself — NO stylesheet on the QDialog
        _outer = QVBoxLayout(self)
        _outer.setContentsMargins(0, 0, 0, 0)
        _outer.setSpacing(0)

        # Inner content widget carries the background
        _inner = QWidget()
        _inner.setStyleSheet(
            f"background: {BG}; color: {T1}; font-family: 'Segoe UI', 'Consolas', monospace;"
        )
        _inner.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        _outer.addWidget(_inner)

        root = QVBoxLayout(_inner)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # Step indicator
        self._step_bar = _StepIndicator()
        root.addWidget(self._step_bar)

        # Pages
        self._stack = QStackedWidget()
        root.addWidget(self._stack, stretch=1)

        self._page1 = self._build_welcome()
        self._page2 = self._build_create_account()
        self._page3 = self._build_totp()
        self._stack.addWidget(self._page1)
        self._stack.addWidget(self._page2)
        self._stack.addWidget(self._page3)

        self._go_to(0)

    # ── Navigation ───────────────────────────────────────────────────────

    def _go_to(self, idx: int):
        self._stack.setCurrentIndex(idx)
        self._step_bar.set_step(idx)

    # ── Page 1: Welcome ──────────────────────────────────────────────────

    def _build_welcome(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(40, 40, 40, 40)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)

        icon = QLabel()
        icon.setPixmap(qta.icon("fa5s.bolt", color=ORANGE).pixmap(QSize(48, 48)))
        icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(icon)
        lay.addSpacing(12)

        title = QLabel("OSINT PROFILER")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setStyleSheet(f"color: {T1}; font-size: 22px; font-weight: 900; letter-spacing: 4px;")
        lay.addWidget(title)

        ver = QLabel("v2.0  -  Criminal Intelligence Platform")
        ver.setAlignment(Qt.AlignmentFlag.AlignCenter)
        ver.setStyleSheet(f"color: {T3}; font-size: 13px; font-weight: bold;")
        lay.addWidget(ver)
        lay.addSpacing(16)

        sep = QFrame()
        sep.setFrameShape(QFrame.Shape.HLine)
        sep.setStyleSheet(f"color: {BORDER};")
        lay.addWidget(sep)
        lay.addSpacing(20)

        body = QLabel("No user accounts exist.\nCreate an administrator account to begin.")
        body.setAlignment(Qt.AlignmentFlag.AlignCenter)
        body.setWordWrap(True)
        body.setStyleSheet(f"color: {T1}; font-size: 15px; font-weight: 900;")
        lay.addWidget(body)
        lay.addSpacing(30)

        btn = QPushButton("  Begin Setup")
        btn.setIcon(qta.icon("fa5s.arrow-right", color=T1))
        btn.setStyleSheet(_BTN_PRIMARY)
        btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        btn.clicked.connect(lambda: self._go_to(1))
        lay.addWidget(btn, alignment=Qt.AlignmentFlag.AlignCenter)

        lay.addStretch()
        return page

    # ── Page 2: Create Admin ─────────────────────────────────────────────

    def _build_create_account(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(36, 20, 36, 20)
        lay.setSpacing(6)

        hdr = QLabel("CREATE ADMIN ACCOUNT")
        hdr.setStyleSheet(f"color: {T1}; font-size: 16px; font-weight: 900; letter-spacing: 2px;")
        lay.addWidget(hdr)
        sep = QFrame()
        sep.setFrameShape(QFrame.Shape.HLine)
        sep.setStyleSheet(f"color: {BORDER};")
        lay.addWidget(sep)
        lay.addSpacing(6)

        # Display Name
        lay.addWidget(self._lbl("Display Name"))
        self._display_name = QLineEdit()
        self._display_name.setPlaceholderText("Your full name")
        self._display_name.setStyleSheet(_INPUT_CSS)
        lay.addWidget(self._display_name)

        # Username
        lay.addWidget(self._lbl("Username"))
        self._username = QLineEdit()
        self._username.setPlaceholderText("3-32 chars, letters/numbers/underscores")
        self._username.setStyleSheet(_INPUT_CSS)
        lay.addWidget(self._username)

        # Password
        lay.addWidget(self._lbl("Password"))
        pw_row = QHBoxLayout()
        self._password = QLineEdit()
        self._password.setEchoMode(QLineEdit.EchoMode.Password)
        self._password.setPlaceholderText("Minimum 8 characters")
        self._password.setStyleSheet(_INPUT_CSS)
        pw_row.addWidget(self._password)
        self._pw_toggle = QPushButton()
        self._pw_toggle.setIcon(qta.icon("fa5s.eye", color=T3))
        self._pw_toggle.setFixedSize(36, 36)
        self._pw_toggle.setStyleSheet(
            f"QPushButton {{ background: transparent; border: none; }} QPushButton:hover {{ background: {INDIGO}; border-radius: 6px; }}"
        )
        self._pw_toggle.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._pw_toggle.clicked.connect(self._toggle_password_vis)
        pw_row.addWidget(self._pw_toggle)
        lay.addLayout(pw_row)

        # Strength bar
        self._strength_bar = _StrengthBar()
        lay.addWidget(self._strength_bar)

        # Confirm password
        lay.addWidget(self._lbl("Confirm Password"))
        self._confirm = QLineEdit()
        self._confirm.setEchoMode(QLineEdit.EchoMode.Password)
        self._confirm.setPlaceholderText("Re-enter password")
        self._confirm.setStyleSheet(_INPUT_CSS)
        lay.addWidget(self._confirm)

        # Security Q1
        lay.addSpacing(4)
        lay.addWidget(self._lbl("Security Question 1"))
        self._q1 = QComboBox()
        self._q1.addItem("-- Select a question --")
        self._q1.addItems(SECURITY_QUESTIONS)
        self._q1.setStyleSheet(_COMBO_CSS)
        lay.addWidget(self._q1)
        self._a1 = QLineEdit()
        self._a1.setPlaceholderText("Your answer (min 3 characters)")
        self._a1.setStyleSheet(_INPUT_CSS)
        lay.addWidget(self._a1)

        # Security Q2
        lay.addWidget(self._lbl("Security Question 2"))
        self._q2 = QComboBox()
        self._q2.addItem("-- Select a question --")
        self._q2.addItems(SECURITY_QUESTIONS)
        self._q2.setStyleSheet(_COMBO_CSS)
        lay.addWidget(self._q2)
        self._a2 = QLineEdit()
        self._a2.setPlaceholderText("Your answer (min 3 characters)")
        self._a2.setStyleSheet(_INPUT_CSS)
        lay.addWidget(self._a2)

        # Disable Q1 choice in Q2 dropdown
        self._q1.currentIndexChanged.connect(self._sync_q2_options)

        # Error label
        self._error_lbl = QLabel("")
        self._error_lbl.setStyleSheet(f"color: {RED}; font-size: 12px; font-weight: 900;")
        self._error_lbl.setWordWrap(True)
        self._error_lbl.hide()
        lay.addWidget(self._error_lbl)

        lay.addSpacing(6)

        # Buttons
        btn_row = QHBoxLayout()
        back_btn = QPushButton("  Back")
        back_btn.setIcon(qta.icon("fa5s.arrow-left", color=T3))
        back_btn.setStyleSheet(_BTN_SECONDARY)
        back_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        back_btn.clicked.connect(lambda: self._go_to(0))
        btn_row.addWidget(back_btn)

        btn_row.addStretch()

        self._create_btn = QPushButton("  Create Account")
        self._create_btn.setIcon(qta.icon("fa5s.arrow-right", color=T1))
        self._create_btn.setStyleSheet(_BTN_PRIMARY)
        self._create_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._create_btn.clicked.connect(self._on_create)
        btn_row.addWidget(self._create_btn)
        lay.addLayout(btn_row)

        # Live validation
        self._password.textChanged.connect(self._validate_page2)
        self._confirm.textChanged.connect(self._validate_page2)
        self._display_name.textChanged.connect(self._validate_page2)
        self._username.textChanged.connect(self._validate_page2)
        self._a1.textChanged.connect(self._validate_page2)
        self._a2.textChanged.connect(self._validate_page2)
        self._q1.currentIndexChanged.connect(self._validate_page2)
        self._q2.currentIndexChanged.connect(self._validate_page2)

        self._validate_page2()
        return page

    def _lbl(self, text: str) -> QLabel:
        l = QLabel(text)
        l.setStyleSheet(f"color: {T1}; font-size: 13px; font-weight: 900; margin-top: 2px;")
        return l

    def _toggle_password_vis(self):
        if self._password.echoMode() == QLineEdit.EchoMode.Password:
            self._password.setEchoMode(QLineEdit.EchoMode.Normal)
            self._confirm.setEchoMode(QLineEdit.EchoMode.Normal)
            self._pw_toggle.setIcon(qta.icon("fa5s.eye-slash", color=T3))
        else:
            self._password.setEchoMode(QLineEdit.EchoMode.Password)
            self._confirm.setEchoMode(QLineEdit.EchoMode.Password)
            self._pw_toggle.setIcon(qta.icon("fa5s.eye", color=T3))

    def _sync_q2_options(self):
        q1_idx = self._q1.currentIndex()
        model = self._q2.model()
        for i in range(1, self._q2.count()):
            item = model.item(i)
            if item:
                item.setEnabled(i != q1_idx)

    def _validate_page2(self):
        pwd = self._password.text()
        score = _score_password(pwd)
        self._strength_bar.set_score(score)

        valid = True
        if not self._display_name.text().strip():
            valid = False
        if not re.match(r"^[a-zA-Z0-9_]{3,32}$", self._username.text().strip()):
            valid = False
        if len(pwd) < 8 or score < 3:
            valid = False
        if pwd != self._confirm.text():
            valid = False
        if self._q1.currentIndex() == 0 or self._q2.currentIndex() == 0:
            valid = False
        if self._q1.currentIndex() == self._q2.currentIndex():
            valid = False
        if len(self._a1.text().strip()) < 3 or len(self._a2.text().strip()) < 3:
            valid = False

        self._create_btn.setEnabled(valid)

    def _on_create(self):
        self._error_lbl.hide()
        user, err = auth.create_user(
            username=self._username.text().strip(),
            display_name=self._display_name.text().strip(),
            password=self._password.text(),
            role="admin",
            q1=self._q1.currentText(),
            a1=self._a1.text(),
            q2=self._q2.currentText(),
            a2=self._a2.text(),
        )
        if user is None:
            self._error_lbl.setText(err)
            self._error_lbl.show()
            return
        self._created_user = user
        self._go_to(2)

    # ── Page 3: Optional TOTP ────────────────────────────────────────────

    def _build_totp(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(40, 30, 40, 30)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)

        hdr = QLabel("TWO-FACTOR AUTHENTICATION")
        hdr.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hdr.setStyleSheet(f"color: {T1}; font-size: 16px; font-weight: 900; letter-spacing: 2px;")
        lay.addWidget(hdr)
        sep = QFrame()
        sep.setFrameShape(QFrame.Shape.HLine)
        sep.setStyleSheet(f"color: {BORDER};")
        lay.addWidget(sep)
        lay.addSpacing(12)

        desc = QLabel(
            "Protect your account with a one-time code from an\nauthenticator app (Google Authenticator, Authy, etc.)"
        )
        desc.setAlignment(Qt.AlignmentFlag.AlignCenter)
        desc.setWordWrap(True)
        desc.setStyleSheet(f"color: {T2}; font-size: 14px; font-weight: bold;")
        lay.addWidget(desc)
        lay.addSpacing(20)

        # Initial state: two buttons
        self._totp_initial = QWidget()
        init_lay = QVBoxLayout(self._totp_initial)
        init_lay.setAlignment(Qt.AlignmentFlag.AlignCenter)
        init_lay.setSpacing(12)

        skip_btn = QPushButton("  Skip — I'll set this up later")
        skip_btn.setIcon(qta.icon("fa5s.clock", color=T3))
        skip_btn.setStyleSheet(_BTN_SECONDARY)
        skip_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        skip_btn.clicked.connect(self.accept)
        init_lay.addWidget(skip_btn, alignment=Qt.AlignmentFlag.AlignCenter)

        enable_btn = QPushButton("  Enable Two-Factor Auth")
        enable_btn.setIcon(qta.icon("fa5s.shield-alt", color="#FFFFFF"))
        enable_btn.setStyleSheet(_BTN_GREEN)
        enable_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        enable_btn.clicked.connect(self._show_qr)
        init_lay.addWidget(enable_btn, alignment=Qt.AlignmentFlag.AlignCenter)

        lay.addWidget(self._totp_initial)

        # QR state
        self._totp_qr = QWidget()
        self._totp_qr.hide()
        qr_lay = QVBoxLayout(self._totp_qr)
        qr_lay.setAlignment(Qt.AlignmentFlag.AlignCenter)
        qr_lay.setSpacing(8)

        self._qr_label = QLabel()
        self._qr_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._qr_label.setFixedSize(200, 200)
        qr_lay.addWidget(self._qr_label, alignment=Qt.AlignmentFlag.AlignCenter)

        self._manual_key = QLabel()
        self._manual_key.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._manual_key.setStyleSheet(f"color: {T3}; font-size: 12px; font-family: Consolas;")
        self._manual_key.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        qr_lay.addWidget(self._manual_key)

        qr_lay.addSpacing(8)
        qr_lay.addWidget(QLabel("Enter the 6-digit code from your app:"))

        self._totp_input = QLineEdit()
        self._totp_input.setPlaceholderText("000000")
        self._totp_input.setMaxLength(6)
        self._totp_input.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._totp_input.setStyleSheet(
            _INPUT_CSS + "QLineEdit { font-size: 20px; letter-spacing: 8px; }"
        )
        self._totp_input.setFixedWidth(200)
        qr_lay.addWidget(self._totp_input, alignment=Qt.AlignmentFlag.AlignCenter)

        self._totp_status = QLabel("")
        self._totp_status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._totp_status.setStyleSheet(f"color: {RED}; font-size: 12px; font-weight: 900;")
        self._totp_status.hide()
        qr_lay.addWidget(self._totp_status)

        qr_btn_row = QHBoxLayout()
        cancel_2fa = QPushButton("  Cancel")
        cancel_2fa.setStyleSheet(_BTN_SECONDARY)
        cancel_2fa.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        cancel_2fa.clicked.connect(self._cancel_qr)
        qr_btn_row.addWidget(cancel_2fa)

        self._verify_btn = QPushButton("  Verify & Enable")
        self._verify_btn.setIcon(qta.icon("fa5s.check", color="#FFFFFF"))
        self._verify_btn.setStyleSheet(_BTN_GREEN)
        self._verify_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._verify_btn.clicked.connect(self._verify_totp)
        qr_btn_row.addWidget(self._verify_btn)
        qr_lay.addLayout(qr_btn_row)

        lay.addWidget(self._totp_qr)
        lay.addStretch()

        self._totp_secret = None
        self._totp_attempts = 0
        return page

    def _show_qr(self):
        if not self._created_user:
            return
        self._totp_secret = auth.generate_totp_secret()
        uri = auth.get_totp_uri(self._created_user.username, self._totp_secret)

        # Generate QR
        try:
            import qrcode

            img = qrcode.make(uri)
            buf = io.BytesIO()
            img.save(buf, format="PNG")
            buf.seek(0)
            pix = QPixmap()
            pix.loadFromData(buf.read())
            self._qr_label.setPixmap(
                pix.scaled(
                    200,
                    200,
                    Qt.AspectRatioMode.KeepAspectRatio,
                    Qt.TransformationMode.SmoothTransformation,
                )
            )
        except Exception as e:
            self._qr_label.setText(f"QR error: {e}")

        self._manual_key.setText(f"Manual key: {self._totp_secret}")
        self._totp_initial.hide()
        self._totp_qr.show()
        self._totp_input.clear()
        self._totp_input.setFocus()
        self._totp_attempts = 0
        self._totp_status.hide()

    def _cancel_qr(self):
        self._totp_qr.hide()
        self._totp_initial.show()
        self._totp_secret = None

    def _verify_totp(self):
        code = self._totp_input.text().strip()
        if len(code) != 6 or not code.isdigit():
            self._totp_status.setText("Enter a 6-digit code.")
            self._totp_status.show()
            return

        import pyotp

        if pyotp.TOTP(self._totp_secret).verify(code, valid_window=1):
            auth.enable_totp(self._created_user.id, self._totp_secret)
            self.accept()
        else:
            self._totp_attempts += 1
            if self._totp_attempts >= 3:
                self._totp_status.setText("Too many incorrect codes. Please try again later.")
                self._totp_status.show()
                self._cancel_qr()
            else:
                remaining = 3 - self._totp_attempts
                self._totp_status.setText(f"Incorrect code. {remaining} attempt(s) remaining.")
                self._totp_status.show()
                self._totp_input.clear()
                self._totp_input.setFocus()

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


# ── Step Indicator ───────────────────────────────────────────────────────────


class _StepIndicator(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedHeight(50)
        self._step = 0

    def set_step(self, idx: int):
        self._step = idx
        self.update()

    def paintEvent(self, event):
        from PyQt6.QtGui import QBrush, QPainter, QPen

        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w = self.width()
        y = 25
        cx = [w // 4, w // 2, 3 * w // 4]
        r = 10

        # Lines
        pen = QPen(QColor(BORDER), 2)
        p.setPen(pen)
        p.drawLine(cx[0] + r, y, cx[1] - r, y)
        p.drawLine(cx[1] + r, y, cx[2] - r, y)

        # Circles
        for i, x in enumerate(cx):
            if i <= self._step:
                p.setBrush(QBrush(QColor(PANEL)))
                p.setPen(QPen(QColor(_darker(PANEL, 0.20)), 2))
            else:
                p.setBrush(QBrush(QColor(CARD)))
                p.setPen(QPen(QColor(BORDER), 2))
            p.drawEllipse(x - r, y - r, 2 * r, 2 * r)

            # Number
            p.setPen(QColor("#FFFFFF" if i <= self._step else T3))
            f = p.font()
            f.setPixelSize(12)
            f.setBold(True)
            p.setFont(f)
            p.drawText(x - r, y - r, 2 * r, 2 * r, Qt.AlignmentFlag.AlignCenter, str(i + 1))

        p.end()


# ── Strength Bar ─────────────────────────────────────────────────────────────


class _StrengthBar(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedHeight(22)
        self._score = 0

    def set_score(self, score: int):
        self._score = max(0, min(6, score))
        self.update()

    def paintEvent(self, event):
        from PyQt6.QtGui import QBrush, QPainter

        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w = self.width() - 100  # leave room for label
        seg_w = w // 5
        gap = 3
        y, h = 4, 14

        label, color = _STRENGTH_MAP.get(self._score, ("", BORDER))
        filled = 0
        if self._score <= 1:
            filled = 1
        elif self._score == 2:
            filled = 2
        elif self._score == 3:
            filled = 3
        elif self._score == 4:
            filled = 4
        else:
            filled = 5

        for i in range(5):
            if i < filled and self._score > 0:
                p.setBrush(QBrush(QColor(color)))
            else:
                p.setBrush(QBrush(QColor(_lighter(BORDER, 0.30))))
            p.setPen(Qt.PenStyle.NoPen)
            p.drawRoundedRect(i * (seg_w + gap), y, seg_w, h, 3, 3)

        # Label
        if self._score > 0:
            p.setPen(QColor(color))
            f = p.font()
            f.setPixelSize(12)
            f.setBold(True)
            p.setFont(f)
            p.drawText(5 * (seg_w + gap) + 8, y, 90, h, Qt.AlignmentFlag.AlignVCenter, label)

        p.end()
