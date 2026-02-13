"""
Profile Comparison Dialog
Side-by-side comparison of two suspect profiles
"""

from PyQt6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QPushButton,
    QLabel, QComboBox, QTextEdit, QMessageBox, QGroupBox
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont
from app.db import SessionLocal
from app.models import Suspect
from modules.profile_comparator import compare_profiles, get_comparison_summary


class ProfileComparisonDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Compare Profiles - Side by Side Analysis")
        self.setGeometry(150, 150, 1100, 700)
        
        layout = QVBoxLayout(self)
        
        # Header
        header = QLabel("🔍 Profile Comparison Tool")
        header.setStyleSheet("font-size: 18px; font-weight: bold; padding: 10px;")
        layout.addWidget(header)
        
        # Selection area
        selection_group = QGroupBox("Select Two Profiles to Compare")
        selection_layout = QHBoxLayout(selection_group)
        
        # Profile 1 selector
        profile1_layout = QVBoxLayout()
        profile1_layout.addWidget(QLabel("Profile 1:"))
        self.profile1_combo = QComboBox()
        self.profile1_combo.setMinimumWidth(300)
        profile1_layout.addWidget(self.profile1_combo)
        selection_layout.addLayout(profile1_layout)
        
        # VS label
        vs_label = QLabel("VS")
        vs_label.setStyleSheet("font-size: 24px; font-weight: bold; color: #E74C3C; padding: 0 20px;")
        selection_layout.addWidget(vs_label)
        
        # Profile 2 selector
        profile2_layout = QVBoxLayout()
        profile2_layout.addWidget(QLabel("Profile 2:"))
        self.profile2_combo = QComboBox()
        self.profile2_combo.setMinimumWidth(300)
        profile2_layout.addWidget(self.profile2_combo)
        selection_layout.addLayout(profile2_layout)
        
        # Compare button
        self.compare_btn = QPushButton("⚡ Compare")
        self.compare_btn.setStyleSheet("background-color: #3498DB; color: white; font-weight: bold; padding: 10px 30px;")
        self.compare_btn.clicked.connect(self.run_comparison)
        selection_layout.addWidget(self.compare_btn)
        
        layout.addWidget(selection_group)
        
        # Results area
        results_group = QGroupBox("Comparison Results")
        results_layout = QVBoxLayout(results_group)
        
        # Summary box - FIXED TEXT COLOR
        self.summary_box = QTextEdit()
        self.summary_box.setReadOnly(True)
        self.summary_box.setMaximumHeight(150)
        self.summary_box.setStyleSheet("""
            background-color: #ECF0F1; 
            color: #2C3E50; 
            font-family: Consolas; 
            font-size: 13px; 
            font-weight: bold;
            padding: 10px;
        """)
        results_layout.addWidget(QLabel("📊 Summary:"))
        results_layout.addWidget(self.summary_box)
        
        # Detailed comparison
        details_layout = QHBoxLayout()
        
        # Profile 1 details - FIXED BACKGROUND AND TEXT
        profile1_group = QGroupBox("Profile 1 Details")
        profile1_group_layout = QVBoxLayout(profile1_group)
        self.profile1_details = QTextEdit()
        self.profile1_details.setReadOnly(True)
        self.profile1_details.setStyleSheet("""
            background-color: #FFFFFF; 
            color: #2C3E50; 
            font-size: 12px;
            padding: 8px;
        """)
        profile1_group_layout.addWidget(self.profile1_details)
        details_layout.addWidget(profile1_group)
        
        # Profile 2 details - FIXED BACKGROUND AND TEXT
        profile2_group = QGroupBox("Profile 2 Details")
        profile2_group_layout = QVBoxLayout(profile2_group)
        self.profile2_details = QTextEdit()
        self.profile2_details.setReadOnly(True)
        self.profile2_details.setStyleSheet("""
            background-color: #FFFFFF; 
            color: #2C3E50; 
            font-size: 12px;
            padding: 8px;
        """)
        profile2_group_layout.addWidget(self.profile2_details)
        details_layout.addWidget(profile2_group)
        
        results_layout.addLayout(details_layout)
        
        layout.addWidget(results_group)
        
        # Bottom buttons
        bottom_buttons = QHBoxLayout()
        
        self.close_btn = QPushButton("Close")
        self.close_btn.clicked.connect(self.accept)
        
        bottom_buttons.addStretch()
        bottom_buttons.addWidget(self.close_btn)
        
        layout.addLayout(bottom_buttons)
        
        # Load profiles
        self.load_profiles()
    
    def load_profiles(self):
        """Load all suspects into combo boxes"""
        db = SessionLocal()
        try:
            suspects = db.query(Suspect).order_by(Suspect.created_at.desc()).all()
            
            if len(suspects) < 2:
                QMessageBox.warning(
                    self,
                    "Insufficient Data",
                    "You need at least 2 scans in the database to compare.\n\nPlease run more scans first."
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
            QMessageBox.warning(self, "Same Profile", "Please select two different profiles to compare!")
            return
        
        try:
            # Run comparison
            result = compare_profiles(suspect_id_1, suspect_id_2)
            
            # Display summary
            summary = get_comparison_summary(result)
            self.summary_box.setText(summary)
            
            # Display profile 1 details
            profile1 = result['suspect1']
            profile1_text = []
            profile1_text.append(f"Target: {profile1['input_value']}")
            profile1_text.append(f"Type: {profile1['input_type']}")
            profile1_text.append(f"Total Findings: {profile1['findings_count']}")
            profile1_text.append(f"High Confidence: {profile1['high_confidence_count']}")
            profile1_text.append(f"\nSources: {', '.join(profile1['sources'])}")
            profile1_text.append(f"\nUnique Sources: {', '.join(result['unique_to_1']) if result['unique_to_1'] else 'None'}")
            
            self.profile1_details.setText("\n".join(profile1_text))
            
            # Display profile 2 details
            profile2 = result['suspect2']
            profile2_text = []
            profile2_text.append(f"Target: {profile2['input_value']}")
            profile2_text.append(f"Type: {profile2['input_type']}")
            profile2_text.append(f"Total Findings: {profile2['findings_count']}")
            profile2_text.append(f"High Confidence: {profile2['high_confidence_count']}")
            profile2_text.append(f"\nSources: {', '.join(profile2['sources'])}")
            profile2_text.append(f"\nUnique Sources: {', '.join(result['unique_to_2']) if result['unique_to_2'] else 'None'}")
            
            self.profile2_details.setText("\n".join(profile2_text))
            
        except Exception as e:
            QMessageBox.critical(self, "Comparison Failed", f"Error during comparison:\n{str(e)}")
