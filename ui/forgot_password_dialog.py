"""
Forgot Password Dialog — OSINT Profiler v2.0
3-phase recovery: identify user → security questions → reset password.
"""

from __future__ import annotations

import re
import sys

import qtawesome as qta
from PyQt6.QtCore import QSize, Qt
from PyQt6.QtGui import QColor, QCursor
from PyQt6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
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
    background: {CARD}; color: {T1}; font-weight: 900; font-size: 14px;
    border-top: 3px solid #FFFFFF; border-left: 3px solid #F8F8F6;
    border-bottom: 3px solid {_darker(BORDER, 0.52)}; border-right: 3px solid {_darker(BORDER, 0.44)};
    border-radius: 10px; padding: 10px 24px;
}}
QPushButton:hover {{ background: {_lighter(BORDER, 0.20)}; }}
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


class ForgotPasswordDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Forgot Password")
        self.resize(460, 420)
        self.setMinimumSize(400, 380)

        self.recovered_username = ""
        self._user = None

        # Wrapper — no stylesheet on QDialog itself
        _outer = QVBoxLayout(self)
        _outer.setContentsMargins(0, 0, 0, 0)
        _outer.setSpacing(0)
        _inner = QWidget()
        _inner.setStyleSheet(
            f"background: {BG}; color: {T1}; font-family: 'Segoe UI', 'Consolas', monospace;"
        )
        _outer.addWidget(_inner)

        root = QVBoxLayout(_inner)
        root.setContentsMargins(30, 24, 30, 24)
        root.setSpacing(0)

        # ── Phase 1: Identify ────────────────────────────────────────────
        self._phase1 = QWidget()
        p1 = QVBoxLayout(self._phase1)
        p1.setContentsMargins(0, 0, 0, 0)
        p1.setSpacing(8)

        p1.addWidget(self._hdr("Find Your Account"))
        p1.addWidget(self._sep())
        p1.addSpacing(12)

        p1.addWidget(self._lbl("Username"))
        self._p1_username = QLineEdit()
        self._p1_username.setPlaceholderText("Enter your username")
        self._p1_username.setStyleSheet(_INPUT_CSS)
        p1.addWidget(self._p1_username)
        p1.addSpacing(8)

        self._p1_status = QLabel("")
        self._p1_status.setWordWrap(True)
        self._p1_status.setStyleSheet(f"color: {RED}; font-size: 12px; font-weight: 900;")
        self._p1_status.hide()
        p1.addWidget(self._p1_status)

        p1_btn = QPushButton("  Continue")
        p1_btn.setIcon(qta.icon("fa5s.arrow-right", color=T1))
        p1_btn.setStyleSheet(_BTN_PRIMARY)
        p1_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        p1_btn.clicked.connect(self._on_continue)
        p1.addWidget(p1_btn)
        p1.addStretch()

        root.addWidget(self._phase1)

        # ── Phase 2: Security Questions ──────────────────────────────────
        self._phase2 = QWidget()
        self._phase2.hide()
        p2 = QVBoxLayout(self._phase2)
        p2.setContentsMargins(0, 0, 0, 0)
        p2.setSpacing(8)

        p2.addWidget(self._hdr("Verify Your Identity"))
        p2.addWidget(self._sep())
        p2.addSpacing(8)

        self._q1_label = QLabel("")
        self._q1_label.setWordWrap(True)
        self._q1_label.setStyleSheet(
            f"color: {T2}; font-size: 13px; font-weight: bold; font-style: italic;"
        )
        p2.addWidget(self._q1_label)
        self._p2_a1 = QLineEdit()
        self._p2_a1.setPlaceholderText("Your answer")
        self._p2_a1.setStyleSheet(_INPUT_CSS)
        p2.addWidget(self._p2_a1)
        p2.addSpacing(6)

        self._q2_label = QLabel("")
        self._q2_label.setWordWrap(True)
        self._q2_label.setStyleSheet(
            f"color: {T2}; font-size: 13px; font-weight: bold; font-style: italic;"
        )
        p2.addWidget(self._q2_label)
        self._p2_a2 = QLineEdit()
        self._p2_a2.setPlaceholderText("Your answer")
        self._p2_a2.setStyleSheet(_INPUT_CSS)
        p2.addWidget(self._p2_a2)
        p2.addSpacing(6)

        self._p2_status = QLabel("")
        self._p2_status.setWordWrap(True)
        self._p2_status.setStyleSheet(f"color: {RED}; font-size: 12px; font-weight: 900;")
        self._p2_status.hide()
        p2.addWidget(self._p2_status)

        p2_btns = QHBoxLayout()
        p2_back = QPushButton("  Back")
        p2_back.setIcon(qta.icon("fa5s.arrow-left", color=T3))
        p2_back.setStyleSheet(_BTN_SECONDARY)
        p2_back.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        p2_back.clicked.connect(self._back_to_p1)
        p2_btns.addWidget(p2_back)
        p2_btns.addStretch()
        self._p2_verify = QPushButton("  Verify")
        self._p2_verify.setIcon(qta.icon("fa5s.check", color=T1))
        self._p2_verify.setStyleSheet(_BTN_PRIMARY)
        self._p2_verify.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._p2_verify.clicked.connect(self._on_verify)
        p2_btns.addWidget(self._p2_verify)
        p2.addLayout(p2_btns)
        p2.addStretch()

        root.addWidget(self._phase2)

        # ── Phase 3: New Password ────────────────────────────────────────
        self._phase3 = QWidget()
        self._phase3.hide()
        p3 = QVBoxLayout(self._phase3)
        p3.setContentsMargins(0, 0, 0, 0)
        p3.setSpacing(8)

        p3.addWidget(self._hdr("Set New Password"))
        p3.addWidget(self._sep())
        p3.addSpacing(8)

        p3.addWidget(self._lbl("New Password"))
        pw_row = QHBoxLayout()
        self._p3_password = QLineEdit()
        self._p3_password.setEchoMode(QLineEdit.EchoMode.Password)
        self._p3_password.setPlaceholderText("Minimum 8 characters")
        self._p3_password.setStyleSheet(_INPUT_CSS)
        pw_row.addWidget(self._p3_password)
        self._p3_toggle = QPushButton()
        self._p3_toggle.setIcon(qta.icon("fa5s.eye", color=T3))
        self._p3_toggle.setFixedSize(36, 36)
        self._p3_toggle.setStyleSheet("background: transparent; border: none;")
        self._p3_toggle.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._p3_toggle.clicked.connect(self._toggle_p3_pw)
        pw_row.addWidget(self._p3_toggle)
        p3.addLayout(pw_row)

        # Strength bar
        self._strength_bar = _StrengthBar()
        p3.addWidget(self._strength_bar)

        p3.addWidget(self._lbl("Confirm Password"))
        self._p3_confirm = QLineEdit()
        self._p3_confirm.setEchoMode(QLineEdit.EchoMode.Password)
        self._p3_confirm.setPlaceholderText("Re-enter new password")
        self._p3_confirm.setStyleSheet(_INPUT_CSS)
        p3.addWidget(self._p3_confirm)
        p3.addSpacing(6)

        self._p3_status = QLabel("")
        self._p3_status.setWordWrap(True)
        self._p3_status.setStyleSheet(f"color: {RED}; font-size: 12px; font-weight: 900;")
        self._p3_status.hide()
        p3.addWidget(self._p3_status)

        self._p3_reset_btn = QPushButton("  Reset Password")
        self._p3_reset_btn.setIcon(qta.icon("fa5s.key", color="#FFFFFF"))
        self._p3_reset_btn.setStyleSheet(_BTN_GREEN)
        self._p3_reset_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._p3_reset_btn.setEnabled(False)
        self._p3_reset_btn.clicked.connect(self._on_reset)
        p3.addWidget(self._p3_reset_btn)
        p3.addStretch()

        self._p3_password.textChanged.connect(self._validate_p3)
        self._p3_confirm.textChanged.connect(self._validate_p3)

        root.addWidget(self._phase3)

        self._p1_username.returnPressed.connect(self._on_continue)

    # ── Helpers ──────────────────────────────────────────────────────────

    def _hdr(self, text: str) -> QLabel:
        l = QLabel(text)
        l.setStyleSheet(f"color: {T1}; font-size: 16px; font-weight: 900; letter-spacing: 2px;")
        return l

    def _sep(self) -> QFrame:
        f = QFrame()
        f.setFrameShape(QFrame.Shape.HLine)
        f.setStyleSheet(f"color: {BORDER};")
        return f

    def _lbl(self, text: str) -> QLabel:
        l = QLabel(text)
        l.setStyleSheet(f"color: {T1}; font-size: 13px; font-weight: 900;")
        return l

    def _toggle_p3_pw(self):
        if self._p3_password.echoMode() == QLineEdit.EchoMode.Password:
            self._p3_password.setEchoMode(QLineEdit.EchoMode.Normal)
            self._p3_confirm.setEchoMode(QLineEdit.EchoMode.Normal)
            self._p3_toggle.setIcon(qta.icon("fa5s.eye-slash", color=T3))
        else:
            self._p3_password.setEchoMode(QLineEdit.EchoMode.Password)
            self._p3_confirm.setEchoMode(QLineEdit.EchoMode.Password)
            self._p3_toggle.setIcon(qta.icon("fa5s.eye", color=T3))

    # ── Phase transitions ────────────────────────────────────────────────

    def _on_continue(self):
        username = self._p1_username.text().strip()
        if not username:
            self._p1_status.setText("Enter your username.")
            self._p1_status.show()
            return

        user, err = auth.begin_password_recovery(username)
        if user is None:
            self._p1_status.setText(err)
            self._p1_status.show()
            return

        self._user = user
        self._q1_label.setText(f'Q: "{user.security_question_1}"')
        self._q2_label.setText(f'Q: "{user.security_question_2}"')
        self._phase1.hide()
        self._phase2.show()
        self._p2_a1.clear()
        self._p2_a2.clear()
        self._p2_status.hide()
        self._p2_a1.setFocus()

    def _back_to_p1(self):
        self._phase2.hide()
        self._phase1.show()
        self._p1_username.setFocus()

    def _on_verify(self):
        a1 = self._p2_a1.text()
        a2 = self._p2_a2.text()
        if not a1.strip() or not a2.strip():
            self._p2_status.setText("Please answer both questions.")
            self._p2_status.show()
            return

        ok, err = auth.verify_recovery_answers(self._user, a1, a2)
        if not ok:
            self._p2_status.setText(err)
            self._p2_status.show()
            if "locked" in err.lower():
                self._p2_verify.setEnabled(False)
                self._p2_a1.setEnabled(False)
                self._p2_a2.setEnabled(False)
            return

        self._phase2.hide()
        self._phase3.show()
        self._p3_password.clear()
        self._p3_confirm.clear()
        self._p3_status.hide()
        self._p3_password.setFocus()

    def _validate_p3(self):
        pwd = self._p3_password.text()
        score = _score_password(pwd)
        self._strength_bar.set_score(score)

        valid = len(pwd) >= 8 and score >= 3 and pwd == self._p3_confirm.text()
        self._p3_reset_btn.setEnabled(valid)

    def _on_reset(self):
        pwd = self._p3_password.text()
        if auth.reset_password(self._user.id, pwd):
            self.recovered_username = self._user.username
            self.accept()
        else:
            self._p3_status.setText("Failed to reset password. Try again.")
            self._p3_status.show()


# ── Strength Bar (same as setup_wizard) ──────────────────────────────────────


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
        w = self.width() - 100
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

        if self._score > 0:
            p.setPen(QColor(color))
            f = p.font()
            f.setPixelSize(12)
            f.setBold(True)
            p.setFont(f)
            p.drawText(5 * (seg_w + gap) + 8, y, 90, h, Qt.AlignmentFlag.AlignVCenter, label)

        p.end()
