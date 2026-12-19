"""
Profile Comparison Dialog
Side-by-side comparison of two suspect profiles
"""

import ctypes
import sys

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QComboBox,
    QDialog,
    QGraphicsDropShadowEffect,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
)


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


def _cmp_shadow(widget, blur=32, offset=8, alpha=145):
    shadow = QGraphicsDropShadowEffect(widget)
    shadow.setBlurRadius(blur)
    shadow.setOffset(offset, offset)
    shadow.setColor(QColor(0, 0, 0, alpha))
    widget.setGraphicsEffect(shadow)


from app.db import SessionLocal
from app.models import Suspect
from modules.profile_comparator import compare_profiles, get_comparison_summary

_CMP_BTN_COMPARE = """
    QPushButton {
        background-color: #E8E5DC; color: #9A5A20; font-weight: 900; font-size: 15px;
        padding: 12px 32px; border-radius: 10px;
        border-top: 4px solid #FFFFFF; border-left: 4px solid #F8F8F6;
        border-bottom: 4px solid #5A3210; border-right: 4px solid #6A4220;
    }
    QPushButton:hover {
        background-color: #F5F4F0; color: #B57840;
        border-top: 4px solid #FFFFFF; border-left: 4px solid #F8F8F6;
        border-bottom: 4px solid #6A4220; border-right: 4px solid #7A5230;
    }
    QPushButton:pressed {
        background-color: #DDD9CE;
        border-top: 4px solid #5A3210; border-left: 4px solid #6A4220;
        border-bottom: 4px solid #FFFFFF; border-right: 4px solid #F8F8F6;
    }
"""

_CMP_BTN_CLOSE = """
    QPushButton {
        background-color: #E8E5DC; color: #2A2A2A; font-weight: 900; font-size: 14px;
        border-radius: 10px; padding: 8px 16px;
        border-top: 4px solid #FFFFFF; border-left: 4px solid #F8F8F6;
        border-bottom: 4px solid #3A5040; border-right: 4px solid #4A604E;
    }
    QPushButton:hover {
        background-color: #F5F4F0;
        border-top: 4px solid #FFFFFF; border-left: 4px solid #F8F8F6;
        border-bottom: 4px solid #4A6050; border-right: 4px solid #5A7060;
    }
    QPushButton:pressed {
        background-color: #DDD9CE;
        border-top: 4px solid #3A5040; border-left: 4px solid #4A604E;
        border-bottom: 4px solid #FFFFFF; border-right: 4px solid #F8F8F6;
    }
"""

_CMP_GROUP_CSS = """
    QGroupBox {
        background: #F5F4F0;
        border-top: 4px solid #FFFFFF;
        border-left: 4px solid #F8F8F6;
        border-bottom: 4px solid #6A6560;
        border-right: 4px solid #787270;
        border-radius: 10px;
        font-weight: 900;
        font-size: 13px;
        color: #2A2A2A;
        padding-top: 16px;
        margin-top: 8px;
    }
    QGroupBox::title {
        subcontrol-origin: margin;
        left: 12px;
        padding: 0 6px;
        color: #2A2A2A;
        font-weight: 900;
    }
"""

_CMP_COMBO_CSS = """
    QComboBox {
        background: #E0DCD1; color: #2A2A2A; font-weight: 900; font-size: 13px;
        font-family: Consolas;
        border-top: 4px solid #8A8580; border-left: 4px solid #929088;
        border-bottom: 4px solid #FFFFFF; border-right: 4px solid #F8F8F6;
        border-radius: 6px; padding: 6px 10px;
    }
    QComboBox:hover {
        border-top: 4px solid #4A5F4E; border-left: 4px solid #5A6F5E;
        border-bottom: 4px solid #C5D5C8; border-right: 4px solid #BCCFC0;
    }
    QComboBox::drop-down {
        border-left: 2px solid #C5C0B5;
        border-top-right-radius: 6px; border-bottom-right-radius: 6px;
    }
    QComboBox QAbstractItemView {
        background: #F5F4F0; color: #2A2A2A; font-weight: 900;
        selection-background-color: #D5CBE8; selection-color: #2A2A2A;
        border: 2px solid #6A6560;
    }
"""


class ProfileComparisonDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Compare Profiles - Side by Side Analysis")
        self.setMinimumSize(600, 400)
        self.resize(1100, 700)

        self.setStyleSheet("background: #E0DCD1; color: #2A2A2A;")
        layout = QVBoxLayout(self)

        # Header
        header = QLabel("🔍 Profile Comparison Tool")
        header.setStyleSheet(
            "font-size: 18px; font-weight: 900; padding: 10px; color: #2A2A2A; letter-spacing: 2px;"
        )
        layout.addWidget(header)

        # Selection area
        selection_group = QGroupBox("Select Two Profiles to Compare")
        selection_group.setStyleSheet(_CMP_GROUP_CSS)
        _cmp_shadow(selection_group, blur=18, offset=4, alpha=90)
        selection_layout = QHBoxLayout(selection_group)

        # Profile 1 selector
        profile1_layout = QVBoxLayout()
        p1_label = QLabel("Profile 1:")
        p1_label.setStyleSheet("font-weight: 900; font-size: 13px; color: #2A2A2A;")
        profile1_layout.addWidget(p1_label)
        self.profile1_combo = QComboBox()
        self.profile1_combo.setMinimumWidth(300)
        self.profile1_combo.setStyleSheet(_CMP_COMBO_CSS)
        profile1_layout.addWidget(self.profile1_combo)
        selection_layout.addLayout(profile1_layout)

        # VS label
        vs_label = QLabel("VS")
        vs_label.setStyleSheet(
            "font-size: 26px; font-weight: 900; color: #B57840; padding: 0 20px;"
        )
        selection_layout.addWidget(vs_label)

        # Profile 2 selector
        profile2_layout = QVBoxLayout()
        p2_label = QLabel("Profile 2:")
        p2_label.setStyleSheet("font-weight: 900; font-size: 13px; color: #2A2A2A;")
        profile2_layout.addWidget(p2_label)
        self.profile2_combo = QComboBox()
        self.profile2_combo.setMinimumWidth(300)
        self.profile2_combo.setStyleSheet(_CMP_COMBO_CSS)
        profile2_layout.addWidget(self.profile2_combo)
        selection_layout.addLayout(profile2_layout)

        # Compare button
        self.compare_btn = QPushButton("⚡ Compare")
        self.compare_btn.setStyleSheet(_CMP_BTN_COMPARE)
        self.compare_btn.clicked.connect(self.run_comparison)
        selection_layout.addWidget(self.compare_btn)

        layout.addWidget(selection_group)

        # Results area
        results_group = QGroupBox("Comparison Results")
        results_group.setStyleSheet(_CMP_GROUP_CSS)
        _cmp_shadow(results_group, blur=20, offset=5, alpha=95)
        results_layout = QVBoxLayout(results_group)

        # Summary box
        summary_label = QLabel("📊 Summary:")
        summary_label.setStyleSheet("font-weight: 900; font-size: 13px; color: #2A2A2A;")
        self.summary_box = QTextEdit()
        self.summary_box.setReadOnly(True)
        self.summary_box.setMaximumHeight(150)
        self.summary_box.setStyleSheet("""
            background-color: #F5F4F0;
            color: #2A2A2A;
            font-family: Consolas;
            font-size: 13px;
            font-weight: 900;
            padding: 10px;
            border-top: 4px solid #8A8580;
            border-left: 4px solid #929088;
            border-bottom: 4px solid #FFFFFF;
            border-right: 4px solid #F8F8F6;
            border-radius: 8px;
        """)
        _cmp_shadow(self.summary_box, blur=14, offset=3, alpha=70)
        results_layout.addWidget(summary_label)
        results_layout.addWidget(self.summary_box)

        # Detailed comparison
        details_layout = QHBoxLayout()

        # Profile 1 details
        profile1_group = QGroupBox("Profile 1 Details")
        profile1_group.setStyleSheet(_CMP_GROUP_CSS)
        _cmp_shadow(profile1_group, blur=16, offset=4, alpha=85)
        profile1_group_layout = QVBoxLayout(profile1_group)
        self.profile1_details = QTextEdit()
        self.profile1_details.setReadOnly(True)
        self.profile1_details.setStyleSheet("""
            background-color: #F5F4F0;
            color: #2A2A2A;
            font-size: 13px;
            font-weight: 900;
            padding: 8px;
            border-top: 4px solid #8A8580;
            border-left: 4px solid #929088;
            border-bottom: 4px solid #FFFFFF;
            border-right: 4px solid #F8F8F6;
            border-radius: 8px;
        """)
        profile1_group_layout.addWidget(self.profile1_details)
        details_layout.addWidget(profile1_group)

        # Profile 2 details
        profile2_group = QGroupBox("Profile 2 Details")
        profile2_group.setStyleSheet(_CMP_GROUP_CSS)
        _cmp_shadow(profile2_group, blur=16, offset=4, alpha=85)
        profile2_group_layout = QVBoxLayout(profile2_group)
        self.profile2_details = QTextEdit()
        self.profile2_details.setReadOnly(True)
        self.profile2_details.setStyleSheet("""
            background-color: #F5F4F0;
            color: #2A2A2A;
            font-size: 13px;
            font-weight: 900;
            padding: 8px;
            border-top: 4px solid #8A8580;
            border-left: 4px solid #929088;
            border-bottom: 4px solid #FFFFFF;
            border-right: 4px solid #F8F8F6;
            border-radius: 8px;
        """)
        profile2_group_layout.addWidget(self.profile2_details)
        details_layout.addWidget(profile2_group)

        results_layout.addLayout(details_layout)

        layout.addWidget(results_group)

        # Bottom buttons
        bottom_buttons = QHBoxLayout()

        self.close_btn = QPushButton("Close")
        self.close_btn.setStyleSheet(_CMP_BTN_CLOSE)
        self.close_btn.clicked.connect(self.accept)

        bottom_buttons.addStretch()
        bottom_buttons.addWidget(self.close_btn)

        layout.addLayout(bottom_buttons)

        # Load profiles
        self.load_profiles()
        _set_dialog_titlebar(self)

    def load_profiles(self):
        """Load all suspects into combo boxes"""
        db = SessionLocal()
        try:
            suspects = db.query(Suspect).order_by(Suspect.created_at.desc()).all()

            if len(suspects) < 2:
                QMessageBox.warning(
                    self,
                    "Insufficient Data",
                    "You need at least 2 scans in the database to compare.\n\nPlease run more scans first.",
                )
                return

            for suspect in suspects:
                display_text = f"{suspect.input_value} ({suspect.input_type}) - {len(suspect.findings)} findings"

                self.profile1_combo.addItem(display_text, userData=suspect.id)
                self.profile2_combo.addItem(display_text, userData=suspect.id)

            # Set profile2 to second item by default
            if self.profile2_combo.count() > 1:
                self.profile2_combo.setCurrentIndex(1)

        finally:
            db.close()

    def run_comparison(self):
        """Execute profile comparison"""
        if self.profile1_combo.count() < 2:
            QMessageBox.warning(self, "Not Enough Data", "Need at least 2 profiles to compare!")
            return

        # Get selected IDs
        suspect_id_1 = self.profile1_combo.currentData()
        suspect_id_2 = self.profile2_combo.currentData()

        if suspect_id_1 == suspect_id_2:
            QMessageBox.warning(
                self, "Same Profile", "Please select two different profiles to compare!"
            )
            return

        try:
            # Run comparison
            result = compare_profiles(suspect_id_1, suspect_id_2)

            # Display summary
            summary = get_comparison_summary(result)
            self.summary_box.setText(summary)

            # Display profile 1 details
            profile1 = result["suspect1"]
            profile1_text = []
            profile1_text.append(f"Target: {profile1['input_value']}")
            profile1_text.append(f"Type: {profile1['input_type']}")
            profile1_text.append(f"Total Findings: {profile1['findings_count']}")
            profile1_text.append(f"High Confidence: {profile1['high_confidence_count']}")
            profile1_text.append(f"\nSources: {', '.join(profile1['sources'])}")
            profile1_text.append(
                f"\nUnique Sources: {', '.join(result['unique_to_1']) if result['unique_to_1'] else 'None'}"
            )

            self.profile1_details.setText("\n".join(profile1_text))

            # Display profile 2 details
            profile2 = result["suspect2"]
            profile2_text = []
            profile2_text.append(f"Target: {profile2['input_value']}")
            profile2_text.append(f"Type: {profile2['input_type']}")
            profile2_text.append(f"Total Findings: {profile2['findings_count']}")
            profile2_text.append(f"High Confidence: {profile2['high_confidence_count']}")
            profile2_text.append(f"\nSources: {', '.join(profile2['sources'])}")
            profile2_text.append(
                f"\nUnique Sources: {', '.join(result['unique_to_2']) if result['unique_to_2'] else 'None'}"
            )

            self.profile2_details.setText("\n".join(profile2_text))

        except Exception as e:
            QMessageBox.critical(self, "Comparison Failed", f"Error during comparison:\n{str(e)}")
