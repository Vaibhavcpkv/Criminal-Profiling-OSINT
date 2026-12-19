"""
User Management Panel — OSINT Profiler v2.0
Admin-only widget embedded in Settings page. CRUD for users.
"""

from __future__ import annotations

import re
import secrets
import string
import sys

import qtawesome as qta
from PyQt6.QtCore import QSize, Qt, QTimer
from PyQt6.QtGui import QClipboard, QColor, QCursor, QGuiApplication
from PyQt6.QtWidgets import (
    QButtonGroup,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from app import auth
from ui.setup_wizard import _STRENGTH_MAP, SECURITY_QUESTIONS, _score_password, _StrengthBar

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
    border-top: 3px solid #FFFFFF; border-left: 3px solid #F8F8F6;
    border-bottom: 3px solid {_darker(BORDER, 0.52)}; border-right: 3px solid {_darker(BORDER, 0.44)};
    border-radius: 8px; padding: 8px 12px; font-size: 13px; font-weight: 900;
}}
QLineEdit:focus {{
    border-bottom: 3px solid {PANEL}; border-right: 3px solid {_darker(PANEL, 0.30)};
}}
"""

_BTN_SM = f"""
QPushButton {{
    background: {INDIGO}; color: {T1}; font-weight: 900; font-size: 12px;
    border-top: 2px solid {_lighter(INDIGO, 0.35)}; border-left: 2px solid {_lighter(INDIGO, 0.30)};
    border-bottom: 2px solid {_darker(INDIGO, 0.35)}; border-right: 2px solid {_darker(INDIGO, 0.30)};
    border-radius: 6px; padding: 5px 12px;
}}
QPushButton:hover {{ background: {CARD}; border-top: 2px solid #FFFFFF; border-left: 2px solid #F8F8F6; border-bottom: 2px solid {_darker(BORDER, 0.42)}; border-right: 2px solid {_darker(BORDER, 0.36)}; }}
QPushButton:disabled {{ background: {_lighter(BORDER, 0.30)}; color: {T3}; }}
"""

_BTN_DANGER = f"""
QPushButton {{
    background: {_lighter(RED, 0.65)}; color: {RED}; font-weight: 900; font-size: 12px;
    border-top: 2px solid {_lighter(RED, 0.72)}; border-left: 2px solid {_lighter(RED, 0.65)};
    border-bottom: 2px solid {_darker(RED, 0.40)}; border-right: 2px solid {_darker(RED, 0.35)};
    border-radius: 6px; padding: 5px 12px;
}}
QPushButton:hover {{ background: {_lighter(RED, 0.55)}; }}
"""

_BTN_PRIMARY = f"""
QPushButton {{
    background: {ORANGE}; color: {T1}; font-weight: 900; font-size: 13px;
    border-top: 3px solid {_lighter(ORANGE, 0.72)}; border-left: 3px solid {_lighter(ORANGE, 0.65)};
    border-bottom: 3px solid {_darker(ORANGE, 0.60)}; border-right: 3px solid {_darker(ORANGE, 0.52)};
    border-radius: 8px; padding: 8px 20px;
}}
QPushButton:hover {{ background: #B07035; }}
QPushButton:disabled {{ background: {BORDER}; color: {T3}; border: 2px solid {BORDER}; }}
"""

_BTN_GREEN = f"""
QPushButton {{
    background: {SURFACE}; color: #FFFFFF; font-weight: 900; font-size: 13px;
    border-top: 3px solid {_lighter(SURFACE, 0.45)}; border-left: 3px solid {_lighter(SURFACE, 0.40)};
    border-bottom: 3px solid {_darker(SURFACE, 0.45)}; border-right: 3px solid {_darker(SURFACE, 0.40)};
    border-radius: 8px; padding: 5px 14px;
}}
QPushButton:hover {{ background: {_darker(SURFACE, 0.10)}; }}
"""


class UserManagementPanel(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 18, 22, 18)
        lay.setSpacing(14)

        # Header
        hdr_row = QHBoxLayout()
        hdr_col = QVBoxLayout()
        hdr_col.setSpacing(2)
        hdr = QLabel("🛡️  USER MANAGEMENT")
        hdr.setObjectName("panelTitle")
        hdr.setStyleSheet(f"color: {T1}; font-size: 16px; font-weight: 900; letter-spacing: 1.5px;")
        hdr_col.addWidget(hdr)
        sub = QLabel("Manage analyst accounts, roles, active status, and password resets.")
        sub.setObjectName("panelSubtitle")
        sub.setStyleSheet(f"color: {T3}; font-size: 12px;")
        hdr_col.addWidget(sub)
        hdr_row.addLayout(hdr_col)
        hdr_row.addStretch()

        add_btn = QPushButton("＋  Add User")
        add_btn.setObjectName("primaryActionBtn")
        add_btn.setStyleSheet(_BTN_GREEN)
        add_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        add_btn.clicked.connect(self._add_user)
        hdr_row.addWidget(add_btn)
        lay.addLayout(hdr_row)

        sep = QFrame()
        sep.setFrameShape(QFrame.Shape.HLine)
        sep.setObjectName("panelDivider")
        sep.setStyleSheet(f"color: {BORDER};")
        lay.addWidget(sep)

        # Scroll area for user rows
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea { border: none; background: transparent; }")
        self._list_widget = QWidget()
        self._list_layout = QVBoxLayout(self._list_widget)
        self._list_layout.setContentsMargins(4, 6, 4, 10)
        self._list_layout.setSpacing(10)
        self._list_layout.addStretch()
        scroll.setWidget(self._list_widget)
        lay.addWidget(scroll, stretch=1)

        self._refresh()

    def _refresh(self):
        # Clear existing rows
        while self._list_layout.count() > 1:
            item = self._list_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        users = auth.get_all_users()
        session = auth.get_session()
        current_id = session["user_id"] if session else -1

        for user in users:
            row = self._build_row(user, user.id == current_id)
            self._list_layout.insertWidget(self._list_layout.count() - 1, row)

    def _build_row(self, user, is_self: bool) -> QFrame:
        row = QFrame()
        row.setObjectName("userRowCard")
        row.setMouseTracking(True)
        row.setStyleSheet(f"""
            QFrame {{
                background: {CARD};
                border-top: 3px solid #FFFFFF; border-left: 3px solid #F8F8F6;
                border-bottom: 3px solid {_darker(BORDER, 0.42)}; border-right: 3px solid {_darker(BORDER, 0.36)};
                border-radius: 10px;
            }}
        """)
        h = QHBoxLayout(row)
        h.setContentsMargins(16, 12, 16, 12)
        h.setSpacing(12)

        # Icon
        icon_color = PANEL if user.role == "admin" else SURFACE
        icon_lbl = QLabel()
        icon_lbl.setPixmap(
            qta.icon(
                "fa5s.user-shield" if user.role == "admin" else "fa5s.user", color=icon_color
            ).pixmap(QSize(20, 20))
        )
        icon_lbl.setStyleSheet("background: transparent; border: none;")
        h.addWidget(icon_lbl)

        # Username
        uname = QLabel(f"@{user.username}")
        uname.setObjectName("userRowHandle")
        uname.setStyleSheet(
            f"background: transparent; border: none; color: {T1}; font-size: 13px; font-weight: 900; font-family: Consolas;"
        )
        uname.setMinimumWidth(95)
        h.addWidget(uname)

        # Display name
        dname = QLabel(user.display_name)
        dname.setStyleSheet(
            f"background: transparent; border: none; color: {T1}; font-size: 13px; font-weight: bold;"
        )
        dname.setMinimumWidth(110)
        h.addWidget(dname)

        # Role badge with symbol
        is_admin_role = user.role == "admin"
        role_lbl = QLabel("🛡️ ADMIN" if is_admin_role else "👤 ANALYST")
        role_lbl.setObjectName("badgeRoleAdmin" if is_admin_role else "badgeRoleAnalyst")
        role_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        role_lbl.setStyleSheet(
            f"background: transparent; border: none; color: {PANEL if is_admin_role else SURFACE}; font-size: 11px; font-weight: 900;"
        )
        h.addWidget(role_lbl)

        # Status badge with symbol
        status_lbl = QLabel("● ACTIVE" if user.is_active else "⛔ INACTIVE")
        status_lbl.setObjectName("badgeStatusActive" if user.is_active else "badgeStatusInactive")
        status_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        status_color = SURFACE if user.is_active else RED
        status_lbl.setStyleSheet(
            f"background: transparent; border: none; color: {status_color}; font-size: 11px; font-weight: 900;"
        )
        h.addWidget(status_lbl)

        # Last login
        if user.last_login:
            login_text = f"🕒 {user.last_login.strftime('%b %d %H:%M')}"
        else:
            login_text = "🕒 Never"
        login_lbl = QLabel(login_text)
        login_lbl.setObjectName("userRowMeta")
        login_lbl.setStyleSheet(
            f"background: transparent; border: none; color: {T3}; font-size: 12px; font-family: Consolas;"
        )
        h.addWidget(login_lbl)

        h.addStretch()

        # Actions
        # Reset password
        reset_btn = QPushButton("Reset Pwd")
        reset_btn.setStyleSheet(_BTN_SM)
        reset_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        reset_btn.clicked.connect(
            lambda _, uid=user.id, un=user.username: self._reset_password(uid, un)
        )
        h.addWidget(reset_btn)

        if is_self:
            # Can't deactivate yourself
            dash_btn = QPushButton("-")
            dash_btn.setStyleSheet(_BTN_SM)
            dash_btn.setEnabled(False)
            dash_btn.setToolTip("Cannot deactivate your own account")
            h.addWidget(dash_btn)
        elif user.is_active:
            deact_btn = QPushButton("Deactivate")
            deact_btn.setStyleSheet(_BTN_SM)
            deact_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
            deact_btn.clicked.connect(
                lambda _, uid=user.id, un=user.username: self._deactivate(uid, un)
            )
            h.addWidget(deact_btn)
        else:
            act_btn = QPushButton("Activate")
            act_btn.setStyleSheet(_BTN_SM)
            act_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
            act_btn.clicked.connect(lambda _, uid=user.id: self._activate(uid))
            h.addWidget(act_btn)

            del_btn = QPushButton("Delete")
            del_btn.setStyleSheet(_BTN_DANGER)
            del_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
            del_btn.clicked.connect(lambda _, uid=user.id, un=user.username: self._delete(uid, un))
            h.addWidget(del_btn)

        return row

    def _add_user(self):
        dlg = _AddUserDialog(self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self._refresh()

    def _reset_password(self, user_id: int, username: str):
        dlg = _ResetPasswordDialog(user_id, username, self)
        dlg.exec()

    def _deactivate(self, user_id: int, username: str):
        r = QMessageBox.question(
            self,
            "Deactivate User",
            f"Deactivate user '{username}'? They won't be able to log in.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if r != QMessageBox.StandardButton.Yes:
            return
        ok, err = auth.set_active(user_id, False)
        if not ok:
            QMessageBox.warning(self, "Error", err)
        else:
            self._refresh()

    def _activate(self, user_id: int):
        ok, err = auth.set_active(user_id, True)
        if not ok:
            QMessageBox.warning(self, "Error", err)
        else:
            self._refresh()

    def _delete(self, user_id: int, username: str):
        r = QMessageBox.warning(
            self,
            "Delete User",
            f"Permanently delete user '{username}'?\nThis action cannot be undone.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if r != QMessageBox.StandardButton.Yes:
            return
        ok, err = auth.delete_user(user_id)
        if not ok:
            QMessageBox.warning(self, "Error", err)
        else:
            self._refresh()


# ── Add User Dialog ──────────────────────────────────────────────────────────


def _gen_temp_password(length: int = 12) -> str:
    chars = string.ascii_letters + string.digits + "!@#$%"
    while True:
        pwd = "".join(secrets.choice(chars) for _ in range(length))
        if _score_password(pwd) >= 4:
            return pwd


class _AddUserDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Add User")
        self.resize(480, 680)
        self.setMinimumSize(380, 380)
        self._centered = False

        # Inner widget wrapper (background here, not on QDialog)
        inner = QWidget(self)
        inner.setStyleSheet(
            f"background: {BG}; color: {T1}; font-family: 'Segoe UI', 'Consolas', monospace;"
        )
        dlg_lay = QVBoxLayout(self)
        dlg_lay.setContentsMargins(0, 0, 0, 0)
        dlg_lay.addWidget(inner)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setStyleSheet(f"""
            QScrollArea {{ background: transparent; border: none; }}
            QScrollBar:vertical {{ background: {BG}; width: 8px; border: none; border-radius: 4px; }}
            QScrollBar::handle:vertical {{ background: {BORDER}; border-radius: 4px; min-height: 30px; }}
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
        """)

        content = QWidget()
        content.setStyleSheet("background: transparent;")
        lay = QVBoxLayout(content)
        lay.setContentsMargins(22, 16, 22, 16)
        lay.setSpacing(10)

        # ── Card: Identity ───────────────────────────────────────────
        card1 = self._card()
        c1 = QVBoxLayout(card1)
        c1.setContentsMargins(14, 10, 14, 12)
        c1.setSpacing(5)

        c1.addWidget(self._lbl("Display Name"))
        self._display = QLineEdit()
        self._display.setStyleSheet(_INPUT_CSS)
        c1.addWidget(self._display)

        c1.addWidget(self._lbl("Username"))
        self._username = QLineEdit()
        self._username.setPlaceholderText("3-32 chars, letters/numbers/underscores")
        self._username.setStyleSheet(_INPUT_CSS)
        c1.addWidget(self._username)

        c1.addWidget(self._lbl("Role"))
        role_row = QHBoxLayout()
        role_row.setSpacing(12)
        self._role_admin = QRadioButton("Admin")
        self._role_analyst = QRadioButton("Analyst")
        self._role_analyst.setChecked(True)
        for rb in (self._role_admin, self._role_analyst):
            rb.setStyleSheet(f"""
                QRadioButton {{
                    background: transparent;
                    border: none;
                    color: {T1};
                    font-weight: 900;
                    font-size: 12px;
                }}
                QRadioButton::indicator {{
                    width: 14px;
                    height: 14px;
                    border-radius: 7px;
                    border: 2px solid {PANEL};
                    background: transparent;
                }}
                QRadioButton::indicator:checked {{
                    background: {PANEL};
                    border: 2px solid {PANEL};
                }}
                QRadioButton::indicator:hover {{
                    border: 2px solid {INDIGO};
                }}
            """)
        role_row.addWidget(self._role_admin)
        role_row.addWidget(self._role_analyst)
        role_row.addStretch()
        c1.addLayout(role_row)
        lay.addWidget(card1)

        # ── Card: Password ───────────────────────────────────────────
        card2 = self._card()
        c2 = QVBoxLayout(card2)
        c2.setContentsMargins(14, 10, 14, 12)
        c2.setSpacing(5)

        c2.addWidget(self._lbl("Temporary Password"))
        pw_row = QHBoxLayout()
        pw_row.setSpacing(4)
        self._temp_pw = QLineEdit()
        self._temp_pw.setReadOnly(True)
        self._temp_pw.setText(_gen_temp_password())
        self._temp_pw.setStyleSheet(_INPUT_CSS + "QLineEdit { font-family: Consolas; }")
        pw_row.addWidget(self._temp_pw)
        copy_btn = QPushButton("Copy")
        copy_btn.setStyleSheet(_BTN_SM)
        copy_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        copy_btn.clicked.connect(lambda: QGuiApplication.clipboard().setText(self._temp_pw.text()))
        pw_row.addWidget(copy_btn)
        regen_btn = QPushButton("New")
        regen_btn.setStyleSheet(_BTN_SM)
        regen_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        regen_btn.clicked.connect(lambda: self._temp_pw.setText(_gen_temp_password()))
        pw_row.addWidget(regen_btn)
        c2.addLayout(pw_row)
        lay.addWidget(card2)

        # ── Card: Security Questions ─────────────────────────────────
        _combo_css = f"QComboBox {{ background: {CARD}; color: {T1}; border: 2px solid {BORDER}; border-radius: 6px; padding: 6px 10px; font-size: 12px; }} QComboBox::drop-down {{ border: none; }}"

        card3 = self._card()
        c3 = QVBoxLayout(card3)
        c3.setContentsMargins(14, 10, 14, 12)
        c3.setSpacing(5)

        c3.addWidget(self._lbl("Security Question 1"))
        self._q1 = QComboBox()
        self._q1.addItem("-- Select --")
        self._q1.addItems(SECURITY_QUESTIONS)
        self._q1.setStyleSheet(_combo_css)
        c3.addWidget(self._q1)
        self._a1 = QLineEdit()
        self._a1.setPlaceholderText("Answer (min 3 chars)")
        self._a1.setStyleSheet(_INPUT_CSS)
        c3.addWidget(self._a1)

        c3.addSpacing(4)
        c3.addWidget(self._lbl("Security Question 2"))
        self._q2 = QComboBox()
        self._q2.addItem("-- Select --")
        self._q2.addItems(SECURITY_QUESTIONS)
        self._q2.setStyleSheet(_combo_css)
        c3.addWidget(self._q2)
        self._a2 = QLineEdit()
        self._a2.setPlaceholderText("Answer (min 3 chars)")
        self._a2.setStyleSheet(_INPUT_CSS)
        c3.addWidget(self._a2)
        lay.addWidget(card3)

        self._q1.currentIndexChanged.connect(self._sync_q2)

        self._error = QLabel("")
        self._error.setStyleSheet(
            f"color: {RED}; font-size: 11px; font-weight: 900; background: transparent; border: none;"
        )
        self._error.setWordWrap(True)
        self._error.hide()
        lay.addWidget(self._error)

        self._create_btn = QPushButton("  Create User")
        self._create_btn.setIcon(qta.icon("fa5s.user-plus", color=T1))
        self._create_btn.setStyleSheet(_BTN_PRIMARY)
        self._create_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._create_btn.clicked.connect(self._on_create)
        lay.addWidget(self._create_btn)

        lay.addStretch()
        scroll.setWidget(content)
        inner_lay = QVBoxLayout(inner)
        inner_lay.setContentsMargins(0, 0, 0, 0)
        inner_lay.addWidget(scroll)

    def showEvent(self, event):
        super().showEvent(event)
        if not self._centered:
            self._centered = True
            QTimer.singleShot(50, lambda: _set_titlebar_color(self))
            geo = self.screen().availableGeometry()
            fg = self.frameGeometry()
            fg.moveCenter(geo.center())
            self.move(fg.topLeft())

    def _card(self) -> QFrame:
        f = QFrame()
        f.setStyleSheet(f"""
            QFrame {{
                background: {CARD};
                border-top: 2px solid #FFFFFF; border-left: 2px solid #F8F8F6;
                border-bottom: 2px solid {_darker(BORDER, 0.30)}; border-right: 2px solid {_darker(BORDER, 0.22)};
                border-radius: 8px;
            }}
        """)
        return f

    def _lbl(self, text: str) -> QLabel:
        l = QLabel(text)
        l.setStyleSheet(
            f"color: {T1}; font-size: 12px; font-weight: 900; margin-top: 2px; background: transparent; border: none;"
        )
        return l

    def _sync_q2(self):
        q1_idx = self._q1.currentIndex()
        model = self._q2.model()
        for i in range(1, self._q2.count()):
            item = model.item(i)
            if item:
                item.setEnabled(i != q1_idx)

    def _on_create(self):
        self._error.hide()
        display = self._display.text().strip()
        username = self._username.text().strip()
        password = self._temp_pw.text()
        role = "admin" if self._role_admin.isChecked() else "analyst"

        if not display:
            self._error.setText("Display name is required.")
            self._error.show()
            return
        if self._q1.currentIndex() == 0 or self._q2.currentIndex() == 0:
            self._error.setText("Both security questions are required.")
            self._error.show()
            return
        if self._q1.currentIndex() == self._q2.currentIndex():
            self._error.setText("Security questions must be different.")
            self._error.show()
            return
        if len(self._a1.text().strip()) < 3 or len(self._a2.text().strip()) < 3:
            self._error.setText("Answers must be at least 3 characters.")
            self._error.show()
            return

        user, err = auth.create_user(
            username=username,
            display_name=display,
            password=password,
            role=role,
            q1=self._q1.currentText(),
            a1=self._a1.text(),
            q2=self._q2.currentText(),
            a2=self._a2.text(),
        )
        if user is None:
            self._error.setText(err)
            self._error.show()
            return
        self.accept()


# ── Reset Password Dialog ────────────────────────────────────────────────────


class _ResetPasswordDialog(QDialog):
    def __init__(self, user_id: int, username: str, parent=None):
        super().__init__(parent)
        self._user_id = user_id
        self.setWindowTitle(f"Reset Password — {username}")
        self.resize(430, 340)
        self.setMinimumSize(340, 250)
        self._centered = False

        inner = QWidget(self)
        inner.setStyleSheet(
            f"background: {BG}; color: {T1}; font-family: 'Segoe UI', 'Consolas', monospace;"
        )
        dlg_lay = QVBoxLayout(self)
        dlg_lay.setContentsMargins(0, 0, 0, 0)
        dlg_lay.addWidget(inner)

        lay = QVBoxLayout(inner)
        lay.setContentsMargins(22, 16, 22, 16)
        lay.setSpacing(10)

        card = QFrame()
        card.setStyleSheet(f"""
            QFrame {{
                background: {CARD};
                border-top: 2px solid #FFFFFF; border-left: 2px solid #F8F8F6;
                border-bottom: 2px solid {_darker(BORDER, 0.30)}; border-right: 2px solid {_darker(BORDER, 0.22)};
                border-radius: 8px;
            }}
        """)
        cl = QVBoxLayout(card)
        cl.setContentsMargins(14, 12, 14, 14)
        cl.setSpacing(6)

        hdr = QLabel(f"New password for <b>{username}</b>")
        hdr.setStyleSheet(f"color: {T1}; font-size: 13px; background: transparent; border: none;")
        cl.addWidget(hdr)

        self._pw = QLineEdit()
        self._pw.setEchoMode(QLineEdit.EchoMode.Password)
        self._pw.setPlaceholderText("Min 8 characters")
        self._pw.setStyleSheet(_INPUT_CSS)
        cl.addWidget(self._pw)

        self._bar = _StrengthBar()
        self._bar.setFixedHeight(6)
        cl.addWidget(self._bar)

        confirm_lbl = QLabel("Confirm")
        confirm_lbl.setStyleSheet(
            f"color: {T1}; font-size: 12px; font-weight: 900; background: transparent; border: none;"
        )
        cl.addWidget(confirm_lbl)
        self._confirm = QLineEdit()
        self._confirm.setEchoMode(QLineEdit.EchoMode.Password)
        self._confirm.setStyleSheet(_INPUT_CSS)
        cl.addWidget(self._confirm)

        self._status = QLabel("")
        self._status.setStyleSheet(
            f"color: {RED}; font-size: 11px; font-weight: 900; background: transparent; border: none;"
        )
        self._status.hide()
        cl.addWidget(self._status)

        self._reset_btn = QPushButton("  Reset Password")
        self._reset_btn.setStyleSheet(_BTN_PRIMARY)
        self._reset_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._reset_btn.setEnabled(False)
        self._reset_btn.clicked.connect(self._on_reset)
        cl.addWidget(self._reset_btn)

        lay.addWidget(card)
        lay.addStretch()

        self._pw.textChanged.connect(self._validate)
        self._confirm.textChanged.connect(self._validate)

    def showEvent(self, event):
        super().showEvent(event)
        if not self._centered:
            self._centered = True
            QTimer.singleShot(50, lambda: _set_titlebar_color(self))
            geo = self.screen().availableGeometry()
            fg = self.frameGeometry()
            fg.moveCenter(geo.center())
            self.move(fg.topLeft())

    def _validate(self):
        pwd = self._pw.text()
        score = _score_password(pwd)
        self._bar.set_score(score)
        self._reset_btn.setEnabled(len(pwd) >= 8 and score >= 3 and pwd == self._confirm.text())

    def _on_reset(self):
        if auth.admin_reset_password(self._user_id, self._pw.text()):
            QMessageBox.information(self, "Success", "Password has been reset.")
            self.accept()
        else:
            self._status.setText("Failed to reset password.")
            self._status.show()
