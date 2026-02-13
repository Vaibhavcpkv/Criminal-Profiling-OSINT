"""
Database Viewer Dialog
Displays all scans with ability to view details, delete, and clear database
"""

from PyQt6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QPushButton,
    QTableWidget, QTableWidgetItem, QLabel, QMessageBox,
    QHeaderView, QAbstractItemView
)
from PyQt6.QtCore import Qt
from app.db import SessionLocal
from app.models import Suspect, Finding
from datetime import datetime


class DatabaseViewerDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Database Viewer - All Scans")
        self.setGeometry(200, 200, 1000, 600)
        
        layout = QVBoxLayout(self)
        
        # Header
        header = QLabel("📊 All Scans in Database")
        header.setStyleSheet("font-size: 16px; font-weight: bold; padding: 10px;")
        layout.addWidget(header)
        
        # Table
        self.table = QTableWidget()
        self.table.setColumnCount(6)
        self.table.setHorizontalHeaderLabels([
            "ID", "Type", "Target", "Findings", "Scan Date", "Actions"
        ])
        
        # Table settings
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        
        layout.addWidget(self.table)
        
        # Stats label
        self.stats_label = QLabel()
        self.stats_label.setStyleSheet("padding: 5px; color: #7F8C8D;")
        layout.addWidget(self.stats_label)
        
        # Bottom buttons
        bottom_buttons = QHBoxLayout()
        
        self.refresh_btn = QPushButton("🔄 Refresh")
        self.refresh_btn.clicked.connect(self.load_scans)
        
        self.clear_all_btn = QPushButton("🗑️ Clear All Scans")
        self.clear_all_btn.setStyleSheet("background-color: #E74C3C; color: white; font-weight: bold;")
        self.clear_all_btn.clicked.connect(self.clear_all_scans)
        
        self.close_btn = QPushButton("Close")
        self.close_btn.clicked.connect(self.accept)
        
        bottom_buttons.addWidget(self.refresh_btn)
        bottom_buttons.addStretch()
        bottom_buttons.addWidget(self.clear_all_btn)
        bottom_buttons.addWidget(self.close_btn)
        
        layout.addLayout(bottom_buttons)
        
        # Load initial data
        self.load_scans()
    
    def load_scans(self):
        """Load all scans from database"""
        db = SessionLocal()
        try:
            suspects = db.query(Suspect).order_by(Suspect.created_at.desc()).all()
            
            self.table.setRowCount(0)
            
            for row_idx, suspect in enumerate(suspects):
                self.table.insertRow(row_idx)
                
                # ID
                id_item = QTableWidgetItem(str(suspect.id))
                id_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                self.table.setItem(row_idx, 0, id_item)
                
                # Type
                type_item = QTableWidgetItem(suspect.input_type.upper())
                type_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                self.table.setItem(row_idx, 1, type_item)
                
                # Target
                target_item = QTableWidgetItem(suspect.input_value)
                self.table.setItem(row_idx, 2, target_item)
                
                # Findings count
                findings_count = len(suspect.findings)
                findings_item = QTableWidgetItem(str(findings_count))
                findings_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                self.table.setItem(row_idx, 3, findings_item)
                
                # Scan date
                date_str = suspect.created_at.strftime("%Y-%m-%d %H:%M:%S") if suspect.created_at else "—"
                date_item = QTableWidgetItem(date_str)
                date_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                self.table.setItem(row_idx, 4, date_item)
                
                # Actions - Delete button
                delete_btn = QPushButton("🗑️ Delete")
                delete_btn.setStyleSheet("background-color: #E74C3C; color: white;")
                delete_btn.clicked.connect(lambda checked, sid=suspect.id: self.delete_scan(sid))
                self.table.setCellWidget(row_idx, 5, delete_btn)
            
            # Update stats
            total_findings = sum(len(s.findings) for s in suspects)
            self.stats_label.setText(
                f"Total Scans: {len(suspects)} | Total Findings: {total_findings}"
            )
            
        finally:
            db.close()
    
    def delete_scan(self, suspect_id: int):
        """Delete a specific scan"""
        reply = QMessageBox.question(
            self,
            "Confirm Delete",
            f"Are you sure you want to delete scan ID {suspect_id}?\n\nThis will remove all associated findings.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.Yes:
            db = SessionLocal()
            try:
                suspect = db.query(Suspect).filter(Suspect.id == suspect_id).first()
                if suspect:
                    db.delete(suspect)
                    db.commit()
                    QMessageBox.information(self, "Success", f"Scan ID {suspect_id} deleted successfully!")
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
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
            )
            
            if reply == QMessageBox.StandardButton.Yes:
                # Double confirmation
                final_reply = QMessageBox.warning(
                    self,
                    "⚠️ FINAL CONFIRMATION",
                    "This is your FINAL warning!\n\n"
                    f"Delete ALL {count} scans permanently?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
                )
                
                if final_reply == QMessageBox.StandardButton.Yes:
                    db.query(Suspect).delete()
                    db.commit()
                    QMessageBox.information(
                        self,
                        "Success",
                        f"All {count} scans cleared successfully!"
                    )
                    self.load_scans()  # Refresh table
        
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to clear database:\n{str(e)}")
        finally:
            db.close()
