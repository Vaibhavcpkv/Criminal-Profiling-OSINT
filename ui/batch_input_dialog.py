# ui/batch_input_dialog.py

"""
Batch Input Dialog - Enter multiple identifiers for comprehensive profiling
"""

import ctypes
import re
import sys

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QMessageBox,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
)

# Platforms that can be targeted per-username.
# Must match the exact strings used in _emit_module() calls in core/worker.py.
FILTERABLE_PLATFORMS = [
    "Discord",
    "GitHub",
    "Instagram",
    "LinkedIn",
    "Pinterest",
    "Reddit",
    "Sherlock",
    "Snapchat",
    "Telegram",
    "Twitch",
    "Twitter",
]

_PLATFORM_LOWER = {p.lower(): p for p in FILTERABLE_PLATFORMS}


def _set_dialog_titlebar(widget, hex_color="#7A8F7E"):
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


class SmartBatchEdit(QTextEdit):
    """QTextEdit with platform autocomplete triggered by typing '[' on a username line."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._popup = QListWidget()
        self._popup.setWindowFlags(Qt.WindowType.ToolTip | Qt.WindowType.FramelessWindowHint)
        self._popup.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._popup.setMouseTracking(True)
        self._popup.setStyleSheet(
            "QListWidget {"
            "  background-color: #F5F4F0;"
            "  color: #2A2A2A;"
            "  border: 2px solid #7A8F7E;"
            "  border-radius: 4px;"
            "  font-family: 'Courier New';"
            "  font-size: 13px;"
            "  font-weight: 900;"
            "  padding: 2px;"
            "}"
            "QListWidget::item { padding: 3px 8px; }"
            "QListWidget::item:selected { background-color: #7A8F7E; color: #FFFFFF; }"
            "QListWidget::item:hover { background-color: #E0DCD1; }"
        )
        self._popup.itemClicked.connect(self._on_item_clicked)
        self._popup.hide()

    def keyPressEvent(self, event):
        key = event.key()
        if self._popup.isVisible():
            if key in (Qt.Key.Key_Tab, Qt.Key.Key_Return, Qt.Key.Key_Enter):
                item = self._popup.currentItem()
                if item:
                    self._insert_completion(item.text())
                self._popup.hide()
                return
            elif key == Qt.Key.Key_Escape:
                self._popup.hide()
                return
            elif key == Qt.Key.Key_Up:
                self._popup.setCurrentRow(max(0, self._popup.currentRow() - 1))
                return
            elif key == Qt.Key.Key_Down:
                self._popup.setCurrentRow(
                    min(self._popup.count() - 1, self._popup.currentRow() + 1)
                )
                return
        super().keyPressEvent(event)
        self._update_completer()

    def focusOutEvent(self, event):
        self._popup.hide()
        super().focusOutEvent(event)

    def hideEvent(self, event):
        self._popup.hide()
        super().hideEvent(event)

    def _get_partial(self) -> str | None:
        """Return partial platform text being typed inside [...], or None if not in brackets."""
        cursor = self.textCursor()
        line = cursor.block().text()
        col = cursor.positionInBlock()
        before = line[:col]

        bracket = before.rfind("[")
        if bracket == -1:
            return None
        after_bracket = before[bracket + 1 :]
        if "]" in after_bracket:
            return None
        last_comma = after_bracket.rfind(",")
        partial = (
            after_bracket[last_comma + 1 :].strip() if last_comma >= 0 else after_bracket.strip()
        )
        return partial

    def _update_completer(self):
        partial = self._get_partial()
        if partial is None:
            self._popup.hide()
            return

        matches = [
            p
            for p in FILTERABLE_PLATFORMS
            if p.lower().startswith(partial.lower()) and p.lower() != partial.lower()
        ]
        if not matches:
            self._popup.hide()
            return

        self._popup.clear()
        for m in matches[:10]:
            self._popup.addItem(m)
        self._popup.setCurrentRow(0)

        rect = self.cursorRect()
        global_pos = self.viewport().mapToGlobal(rect.bottomLeft())
        self._popup.move(global_pos)
        self._popup.resize(190, min(len(matches), 8) * 26 + 6)
        self._popup.show()
        self._popup.raise_()

    def _insert_completion(self, platform: str):
        partial = self._get_partial()
        if partial is None:
            return
        cursor = self.textCursor()
        for _ in range(len(partial)):
            cursor.deletePreviousChar()
        cursor.insertText(platform)
        self.setTextCursor(cursor)

    def _on_item_clicked(self, item):
        self._insert_completion(item.text())
        self._popup.hide()
        self.setFocus()


class BatchInputDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Batch Input - Comprehensive Profile Scan")
        self.setMinimumSize(600, 600)
        self.resize(950, 760)

        self.identifiers = []
        self.setup_ui()
        _set_dialog_titlebar(self)

    def setup_ui(self):
        self.setStyleSheet("background: #E0DCD1; color: #2A2A2A;")
        layout = QVBoxLayout(self)

        # Title
        title = QLabel("COMPREHENSIVE TARGET PROFILING")
        title.setStyleSheet(
            "font-size: 16px; font-weight: 900; color: #2A2A2A; letter-spacing: 2px;"
        )
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(title)

        subtitle = QLabel("Enter all known identifiers for the target (one per line)")
        subtitle.setStyleSheet("font-size: 13px; color: #505050;")
        subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(subtitle)

        layout.addSpacing(4)

        # Instructions
        instructions = QLabel(
            "📝 <b>Format:</b> identifier_type: value<br/>"
            "Examples:<br/>"
            "• username: johndoe<br/>"
            "• email: john@example.com<br/>"
            "• phone: +919876543210<br/>"
            "• domain: example.com<br/>"
            "• ip: 192.168.1.1<br/>"
            "<br/>"
            "💡 <b>Usernames:</b> optionally target specific platforms with <b>[Platform, ...]</b><br/>"
            "• username: johndoe <b>[Twitter, LinkedIn]</b><br/>"
            "• username: d4rkph0en1x <b>[Reddit]</b><br/>"
            "<span style='color:#5A7F5E; font-weight:bold;'>"
            "Type [ after a username to see platform suggestions</span>"
        )
        instructions.setWordWrap(True)
        instructions.setMinimumHeight(185)
        instructions.setStyleSheet(
            "padding: 6px 10px; "
            "background-color: #F5F4F0; "
            "border-radius: 8px; "
            "color: #2A2A2A; "
            "font-size: 13px; "
            "font-weight: 900; "
            "border-top: 4px solid #FFFFFF; "
            "border-left: 4px solid #F8F8F6; "
            "border-bottom: 4px solid #6A6560; "
            "border-right: 4px solid #787270;"
        )
        layout.addWidget(instructions)

        layout.addSpacing(4)

        # Input area
        input_label = QLabel("Enter identifiers (one per line):")
        input_label.setStyleSheet("font-weight: bold; color: #2A2A2A; font-size: 13px;")
        layout.addWidget(input_label)

        self.input_text = SmartBatchEdit()
        self.input_text.setPlaceholderText(
            "username: darkphoenix\n"
            "username: d4rkph03nix [Twitter, Reddit]\n"
            "email: darkphoenix@protonmail.com\n"
            "phone: +919876543210\n"
            "ip: 8.8.8.8"
        )
        self.input_text.setStyleSheet(
            "font-family: 'Courier New'; "
            "font-size: 13px; "
            "font-weight: 900; "
            "background-color: #FFFFFF; "
            "color: #2A2A2A; "
            "border-top: 4px solid #8A8580; "
            "border-left: 4px solid #929088; "
            "border-bottom: 4px solid #FFFFFF; "
            "border-right: 4px solid #F8F8F6; "
            "border-radius: 8px; "
            "padding: 6px;"
        )
        self.input_text.setMinimumHeight(220)
        layout.addWidget(self.input_text, stretch=1)

        # Buttons
        button_layout = QHBoxLayout()

        self.parse_btn = QPushButton("Parse & Preview")
        self.parse_btn.setStyleSheet("""
            QPushButton {
                background-color: #E8E5DC; color: #5A7F5E; font-weight: 900; border-radius: 8px;
                padding: 10px 20px; font-size: 14px;
                border-top: 4px solid #FFFFFF; border-left: 4px solid #F8F8F6;
                border-bottom: 4px solid #3A5040; border-right: 4px solid #4A604E;
            }
            QPushButton:hover {
                background-color: #F5F4F0; color: #7A8F7E;
                border-bottom: 4px solid #4A6050; border-right: 4px solid #5A7060;
            }
            QPushButton:pressed {
                background-color: #DDD9CE;
                border-top: 4px solid #3A5040; border-left: 4px solid #4A604E;
                border-bottom: 4px solid #FFFFFF; border-right: 4px solid #F8F8F6;
            }
        """)
        self.parse_btn.clicked.connect(self.parse_identifiers)

        self.start_btn = QPushButton("Start Comprehensive Scan")
        self.start_btn.setEnabled(False)
        self.start_btn.setStyleSheet("""
            QPushButton {
                background-color: #F0E8DC; color: #9A5A20; font-weight: 900; border-radius: 8px;
                padding: 10px 20px; font-size: 14px;
                border-top: 4px solid #FFFFFF; border-left: 4px solid #F8F8F6;
                border-bottom: 4px solid #5A3210; border-right: 4px solid #6A4220;
            }
            QPushButton:hover {
                background-color: #F5F4F0; color: #B57840;
                border-bottom: 4px solid #6A4220; border-right: 4px solid #7A5230;
            }
            QPushButton:pressed {
                background-color: #E5DDD0;
                border-top: 4px solid #5A3210; border-left: 4px solid #6A4220;
                border-bottom: 4px solid #FFFFFF; border-right: 4px solid #F8F8F6;
            }
            QPushButton:disabled {
                background-color: #E0DCD1; color: #A0A0A0;
                border: 2px solid #C5C0B5;
            }
        """)
        self.start_btn.clicked.connect(self.accept)

        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setStyleSheet("""
            QPushButton {
                background-color: #E8E5DC; color: #2A2A2A; font-weight: 900; border-radius: 8px;
                padding: 10px 20px; font-size: 14px;
                border-top: 4px solid #FFFFFF; border-left: 4px solid #F8F8F6;
                border-bottom: 4px solid #606060; border-right: 4px solid #707070;
            }
            QPushButton:hover {
                background-color: #F5F4F0; color: #505050;
                border-bottom: 4px solid #707070; border-right: 4px solid #808080;
            }
            QPushButton:pressed {
                background-color: #DDD9CE;
                border-top: 4px solid #606060; border-left: 4px solid #707070;
                border-bottom: 4px solid #FFFFFF; border-right: 4px solid #F8F8F6;
            }
        """)
        self.cancel_btn.clicked.connect(self.reject)

        button_layout.addWidget(self.parse_btn)
        button_layout.addWidget(self.start_btn)
        button_layout.addWidget(self.cancel_btn)

        layout.addLayout(button_layout)

        # Preview area
        preview_label = QLabel("Parsed Identifiers Preview:")
        preview_label.setStyleSheet(
            "font-weight: bold; margin-top: 10px; color: #2A2A2A; font-size: 13px;"
        )
        layout.addWidget(preview_label)

        self.preview_text = QTextEdit()
        self.preview_text.setReadOnly(True)
        self.preview_text.setMaximumHeight(100)
        self.preview_text.setStyleSheet(
            "background-color: #F5F4F0; "
            "font-size: 12px; "
            "font-weight: 900; "
            "color: #2A2A2A; "
            "border-top: 4px solid #8A8580; "
            "border-left: 4px solid #929088; "
            "border-bottom: 4px solid #FFFFFF; "
            "border-right: 4px solid #F8F8F6; "
            "border-radius: 8px; "
            "padding: 5px;"
        )
        layout.addWidget(self.preview_text)

    def parse_identifiers(self):
        """Parse input text and validate identifiers."""
        text = self.input_text.toPlainText().strip()

        if not text:
            QMessageBox.warning(self, "Empty Input", "Please enter at least one identifier.")
            return

        self.identifiers = []
        lines = text.split("\n")
        preview_lines = []
        errors = []

        for i, line in enumerate(lines, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            if ":" not in line:
                errors.append(f"Line {i}: Missing colon ':' separator")
                continue

            parts = line.split(":", 1)
            if len(parts) != 2:
                errors.append(f"Line {i}: Invalid format")
                continue

            id_type = parts[0].strip().lower()
            id_value = parts[1].strip()

            valid_types = ["username", "email", "phone", "domain", "ip"]
            if id_type not in valid_types:
                errors.append(f"Line {i}: Invalid type '{id_type}'. Use: {', '.join(valid_types)}")
                continue

            # ── Platform filter (username lines only) ─────────────────────────
            platforms = None
            if id_type == "username":
                bracket_match = re.search(r"\[([^\]]+)\]$", id_value)
                if bracket_match:
                    id_value = id_value[: bracket_match.start()].strip()
                    raw = [p.strip() for p in bracket_match.group(1).split(",") if p.strip()]
                    valid_p, invalid_p = [], []
                    for p in raw:
                        canonical = _PLATFORM_LOWER.get(p.lower())
                        if canonical:
                            valid_p.append(canonical)
                        else:
                            invalid_p.append(p)
                    if invalid_p:
                        errors.append(
                            f"Line {i}: Unknown platform(s): {', '.join(invalid_p)}"
                            " — ignored, all modules will run for this input"
                        )
                    platforms = valid_p if valid_p else None

            if not id_value:
                errors.append(f"Line {i}: Empty value")
                continue

            self.identifiers.append(
                {
                    "type": id_type,
                    "value": id_value,
                    "platforms": platforms,
                }
            )

            if platforms:
                preview_lines.append(
                    f"✓ {id_type.upper()}: {id_value}  →  [{', '.join(platforms)}]"
                )
            else:
                preview_lines.append(f"✓ {id_type.upper()}: {id_value}")

        if self.identifiers:
            self.preview_text.setPlainText("\n".join(preview_lines))
            self.start_btn.setEnabled(True)
            if errors:
                QMessageBox.warning(
                    self,
                    "Parsing Warnings",
                    f"Some lines had errors:\n\n{chr(10).join(errors)}"
                    f"\n\nValid identifiers: {len(self.identifiers)}",
                )
        else:
            self.preview_text.setPlainText("No valid identifiers found.")
            self.start_btn.setEnabled(False)
            if errors:
                QMessageBox.critical(
                    self,
                    "Parsing Errors",
                    f"Could not parse any identifiers:\n\n{chr(10).join(errors)}",
                )

    def get_identifiers(self):
        """Return parsed identifiers."""
        return self.identifiers
