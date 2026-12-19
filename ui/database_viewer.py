"""
Database Viewer Dialog
Displays all scans with ability to view details, delete, and clear database
"""

import ctypes
import sys

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QGraphicsDropShadowEffect,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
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


def _db_shadow(widget, blur=32, offset=8, alpha=145):
    shadow = QGraphicsDropShadowEffect(widget)
    shadow.setBlurRadius(blur)
    shadow.setOffset(offset, offset)
    shadow.setColor(QColor(0, 0, 0, alpha))
    widget.setGraphicsEffect(shadow)


from sqlalchemy import func

from app.db import SessionLocal
from app.models import Finding, Suspect


class DatabaseViewerDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Database Viewer - All Scans")
        self.setMinimumSize(500, 350)
        self.resize(1000, 600)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 18)
        layout.setSpacing(12)

        # Header
        self.setStyleSheet("background: #E0DCD1; color: #2A2A2A;")

        header = QLabel("🗄️  All Scans in Database")
        header.setObjectName("panelTitle")
        header.setStyleSheet("font-size: 16px; font-weight: 900; padding: 6px 2px; color: #2A2A2A;")
        layout.addWidget(header)

        # Table
        self.table = QTableWidget()
        self.table.setMouseTracking(True)
        self.table.viewport().setMouseTracking(True)
        self.table.verticalHeader().setDefaultSectionSize(44)
        self.table.setColumnCount(6)
        self.table.setHorizontalHeaderLabels(
            ["ID", "Type", "Target", "Findings", "Scan Date", "Actions"]
        )

        # Table settings
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.ResizeToContents
        )
        self.table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.ResizeToContents
        )
        self.table.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.ResizeMode.ResizeToContents
        )
        self.table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(5, 120)

        layout.addWidget(self.table)

        # Stats label
        self.table.setStyleSheet("""
            QTableWidget { background: #F5F4F0; color: #2A2A2A; gridline-color: #C5C0B5; font-size: 13px; font-weight: 900; border: 3px solid #6A6560; border-radius: 6px; }
            QTableWidget::item { padding: 4px; }
            QTableWidget::item:alternate { background: #EAE8E2; }
            QHeaderView::section { background: #97A396; color: #2A2A2A; font-weight: 900; padding: 6px; border-top: 3px solid #C5D5C8; border-left: 3px solid #BCCFC0; border-bottom: 3px solid #3A5040; border-right: 3px solid #4A604E; }
            QTableWidget::item:selected { background: #D5CBE8; color: #2A2A2A; }
        """)
        _db_shadow(self.table, blur=20, offset=5, alpha=95)
        self.table.setAlternatingRowColors(True)

        self.stats_label = QLabel()
        self.stats_label.setStyleSheet(
            "padding: 5px; color: #2A2A2A; font-size: 13px; font-weight: bold;"
        )
        layout.addWidget(self.stats_label)

        # Bottom buttons
        bottom_buttons = QHBoxLayout()

        _DB_BTN_STYLE = """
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
        _DB_BTN_DANGER = """
            QPushButton {
                background-color: #F0E0E0; color: #8A2020; font-weight: 900; font-size: 14px;
                border-radius: 10px; padding: 8px 16px;
                border-top: 4px solid #FFFFFF; border-left: 4px solid #F8F8F6;
                border-bottom: 4px solid #601010; border-right: 4px solid #781820;
            }
            QPushButton:hover {
                background-color: #E84040; color: #FFFFFF;
                border-top: 4px solid #F06060; border-left: 4px solid #E85050;
                border-bottom: 4px solid #901010; border-right: 4px solid #A01818;
                padding: 9px 18px;
            }
            QPushButton:pressed {
                background-color: #C03030; color: #FFFFFF;
                border-top: 4px solid #601010; border-left: 4px solid #781820;
                border-bottom: 4px solid #F06060; border-right: 4px solid #E85050;
            }
        """
        self.refresh_btn = QPushButton("🔄 Refresh")
        self.refresh_btn.setStyleSheet(_DB_BTN_STYLE)
        self.refresh_btn.clicked.connect(self.load_scans)

        self.clear_all_btn = QPushButton("🗑️ Clear All Scans")
        self.clear_all_btn.setStyleSheet(_DB_BTN_DANGER)
        self.clear_all_btn.clicked.connect(self.clear_all_scans)

        self.close_btn = QPushButton("Close")
        self.close_btn.setStyleSheet(_DB_BTN_STYLE)
        self.close_btn.clicked.connect(self.accept)

        bottom_buttons.addWidget(self.refresh_btn)
        bottom_buttons.addStretch()
        bottom_buttons.addWidget(self.clear_all_btn)
        bottom_buttons.addWidget(self.close_btn)

        layout.addLayout(bottom_buttons)

        # Load initial data
        self.load_scans()
        _set_dialog_titlebar(self)

    def load_scans(self):
        """Load all scans from database — shows deleted-ID placeholders for gaps."""
        db = SessionLocal()
        try:
            # One query: suspects + finding counts via GROUP BY
            rows = (
                db.query(Suspect, func.count(Finding.id).label("cnt"))
                .outerjoin(Finding, Finding.suspect_id == Suspect.id)
                .group_by(Suspect.id)
                .order_by(Suspect.id.desc())
                .all()
            )

            # Build lookup: id → (suspect, count)
            scan_map = {suspect.id: (suspect, cnt) for suspect, cnt in rows}
            max_id = max(scan_map.keys()) if scan_map else 0

            self.table.setRowCount(0)
            total_findings = 0
            total_active = 0
            row_idx = 0

            _DEL_GRAY = QColor("#B0ADA6")

            # Iterate from max_id down to 1 (latest on top)
            for sid in range(max_id, 0, -1):
                self.table.insertRow(row_idx)
                self.table.setVerticalHeaderItem(row_idx, QTableWidgetItem(str(sid)))

                if sid in scan_map:
                    suspect, cnt = scan_map[sid]
                    total_findings += cnt
                    total_active += 1

                    id_item = QTableWidgetItem(str(suspect.id))
                    id_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                    self.table.setItem(row_idx, 0, id_item)

                    type_item = QTableWidgetItem(suspect.input_type.upper())
                    type_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                    self.table.setItem(row_idx, 1, type_item)

                    self.table.setItem(row_idx, 2, QTableWidgetItem(suspect.input_value))

                    cnt_item = QTableWidgetItem(str(cnt))
                    cnt_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                    self.table.setItem(row_idx, 3, cnt_item)

                    date_str = (
                        suspect.created_at.strftime("%Y-%m-%d %H:%M:%S")
                        if suspect.created_at
                        else "—"
                    )
                    date_item = QTableWidgetItem(date_str)
                    date_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                    self.table.setItem(row_idx, 4, date_item)

                    delete_btn = QPushButton("🗑️ Delete")
                    delete_btn.setMinimumWidth(100)
                    delete_btn.setStyleSheet("""
                        QPushButton {
                            background-color: #F0E0E0; color: #8A2020; font-size: 12px; font-weight: 900;
                            border-radius: 6px; padding: 3px 10px;
                            border-top: 2px solid #FFFFFF; border-left: 2px solid #F8F8F6;
                            border-bottom: 2px solid #904040; border-right: 2px solid #A04848;
                        }
                        QPushButton:hover {
                            background-color: #E84040; color: #FFFFFF;
                            border-top: 2px solid #F06060; border-left: 2px solid #E85050;
                            border-bottom: 2px solid #A02020; border-right: 2px solid #B03030;
                            padding: 4px 12px;
                        }
                        QPushButton:pressed {
                            background-color: #C03030; color: #FFFFFF;
                            border-top: 2px solid #902020; border-left: 2px solid #A02020;
                            border-bottom: 2px solid #F06060; border-right: 2px solid #E85050;
                        }
                    """)
                    delete_btn.clicked.connect(lambda checked, s=suspect.id: self.delete_scan(s))
                    self.table.setCellWidget(row_idx, 5, delete_btn)
                else:
                    # Placeholder row for deleted scan
                    id_item = QTableWidgetItem(str(sid))
                    id_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                    id_item.setForeground(_DEL_GRAY)
                    self.table.setItem(row_idx, 0, id_item)

                    type_item = QTableWidgetItem("—")
                    type_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                    type_item.setForeground(_DEL_GRAY)
                    self.table.setItem(row_idx, 1, type_item)

                    del_item = QTableWidgetItem("⛔  Scan Deleted")
                    del_item.setForeground(_DEL_GRAY)
                    self.table.setItem(row_idx, 2, del_item)

                    cnt_item = QTableWidgetItem("—")
                    cnt_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                    cnt_item.setForeground(_DEL_GRAY)
                    self.table.setItem(row_idx, 3, cnt_item)

                    date_item = QTableWidgetItem("—")
                    date_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                    date_item.setForeground(_DEL_GRAY)
                    self.table.setItem(row_idx, 4, date_item)

                    # No delete button for already-deleted rows
                    placeholder = QLabel("  Deleted")
                    placeholder.setStyleSheet(
                        "color: #B0ADA6; font-size: 12px; font-style: italic;"
                    )
                    self.table.setCellWidget(row_idx, 5, placeholder)

                row_idx += 1

            deleted_count = max_id - total_active
            self.stats_label.setText(
                f"Total Scans: {total_active} | Deleted: {deleted_count} | Total Findings: {total_findings}"
            )

        finally:
            db.close()

    def delete_scan(self, suspect_id: int):
        """Delete a specific scan"""
        reply = QMessageBox.question(
            self,
            "Confirm Delete",
            f"Are you sure you want to delete scan ID {suspect_id}?\n\nThis will remove all associated findings.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )

        if reply == QMessageBox.StandardButton.Yes:
            db = SessionLocal()
            try:
                suspect = db.query(Suspect).filter(Suspect.id == suspect_id).first()
                if suspect:
                    db.delete(suspect)
                    db.commit()
                    QMessageBox.information(
                        self, "Success", f"Scan ID {suspect_id} deleted successfully!"
                    )
                    self.load_scans()  # Refresh table
                else:
                    QMessageBox.warning(self, "Not Found", f"Scan ID {suspect_id} not found.")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to delete scan:\n{str(e)}")
            finally:
                db.close()

    def clear_all_scans(self):
        """Clear all scans from database"""
        db = SessionLocal()
        try:
            count = db.query(Suspect).count()

            if count == 0:
                QMessageBox.information(self, "Empty", "Database is already empty!")
                return

            reply = QMessageBox.warning(
                self,
                "⚠️ Confirm Clear All",
                f"Are you sure you want to delete ALL {count} scans?\n\n"
                "This action CANNOT be undone!\n"
                "All findings will be permanently deleted.",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )

            if reply == QMessageBox.StandardButton.Yes:
                # Double confirmation
                final_reply = QMessageBox.warning(
                    self,
                    "⚠️ FINAL CONFIRMATION",
                    f"This is your FINAL warning!\n\nDelete ALL {count} scans permanently?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                )

                if final_reply == QMessageBox.StandardButton.Yes:
                    db.query(Finding).delete()
                    db.query(Suspect).delete()
                    db.commit()
                    QMessageBox.information(
                        self, "Success", f"All {count} scans cleared successfully!"
                    )
                    self.load_scans()  # Refresh table

        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to clear database:\n{str(e)}")
        finally:
            db.close()
