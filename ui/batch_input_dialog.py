# ui/batch_input_dialog.py

"""
Batch Input Dialog - Enter multiple identifiers for comprehensive profiling
"""

from PyQt6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, 
    QLineEdit, QPushButton, QTextEdit, QMessageBox
)
from PyQt6.QtCore import Qt

class BatchInputDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Batch Input - Comprehensive Profile Scan")
        self.setGeometry(200, 200, 600, 500)
        
        self.identifiers = []
        self.setup_ui()
    
    def setup_ui(self):
        layout = QVBoxLayout(self)
        
        # Title
        title = QLabel("COMPREHENSIVE TARGET PROFILING")
        title.setStyleSheet("font-size: 16px; font-weight: bold; color: #2C3E50;")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(title)
        
        subtitle = QLabel("Enter all known identifiers for the target (one per line)")
        subtitle.setStyleSheet("font-size: 11px; color: #7F8C8D;")
        subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(subtitle)
        
        layout.addSpacing(20)
        
        # Instructions - FIXED CONTRAST
        instructions = QLabel(
            "📝 <b>Format:</b> identifier_type: value<br/>"
            "Examples:<br/>"
            "• username: johndoe<br/>"
            "• email: john@example.com<br/>"
            "• phone: +919876543210<br/>"
            "• username: jdoe123 (aliases)<br/>"
            "• domain: example.com"
        )
        instructions.setStyleSheet(
            "padding: 10px; "
            "background-color: #ECF0F1; "
            "border-radius: 5px; "
            "color: #2C3E50;"
        )
        layout.addWidget(instructions)
        
        layout.addSpacing(10)
        
        # Input area
        input_label = QLabel("Enter identifiers (one per line):")
        input_label.setStyleSheet("font-weight: bold; color: #2C3E50;")
        layout.addWidget(input_label)
        
        self.input_text = QTextEdit()
        self.input_text.setPlaceholderText(
            "username: darkphoenix\n"
            "email: darkphoenix@protonmail.com\n"
            "phone: +919876543210\n"
            "username: d4rkph03nix"
        )
        self.input_text.setStyleSheet(
            "font-family: 'Courier New'; "
            "font-size: 11px; "
            "background-color: white; "
            "color: #2C3E50;"
        )
        layout.addWidget(self.input_text)
        
        # Buttons
        button_layout = QHBoxLayout()
        
        self.parse_btn = QPushButton("Parse & Preview")
        self.parse_btn.setStyleSheet("background-color: #3498DB; color: white; font-weight: bold;")
        self.parse_btn.clicked.connect(self.parse_identifiers)
        
        self.start_btn = QPushButton("Start Comprehensive Scan")
        self.start_btn.setEnabled(False)
        self.start_btn.setStyleSheet("background-color: #27AE60; color: white; font-weight: bold;")
        self.start_btn.clicked.connect(self.accept)
        
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setStyleSheet("background-color: #95A5A6; color: white;")
        self.cancel_btn.clicked.connect(self.reject)
        
        button_layout.addWidget(self.parse_btn)
        button_layout.addWidget(self.start_btn)
        button_layout.addWidget(self.cancel_btn)
        
        layout.addLayout(button_layout)
        
        # Preview area - FIXED CONTRAST
        preview_label = QLabel("Parsed Identifiers Preview:")
        preview_label.setStyleSheet("font-weight: bold; margin-top: 10px; color: #2C3E50;")
        layout.addWidget(preview_label)
        
        self.preview_text = QTextEdit()
        self.preview_text.setReadOnly(True)
        self.preview_text.setMaximumHeight(100)
        self.preview_text.setStyleSheet(
            "background-color: #FFFFFF; "
            "font-size: 10px; "
            "color: #2C3E50; "
            "border: 1px solid #BDC3C7; "
            "padding: 5px;"
        )
        layout.addWidget(self.preview_text)
    
    def parse_identifiers(self):
        """Parse input text and validate identifiers"""
        text = self.input_text.toPlainText().strip()
        
        if not text:
            QMessageBox.warning(self, "Empty Input", "Please enter at least one identifier.")
            return
        
        self.identifiers = []
        lines = text.split('\n')
        
        preview_lines = []
        errors = []
        
        for i, line in enumerate(lines, 1):
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            
            # Parse format: type: value
            if ':' not in line:
                errors.append(f"Line {i}: Missing colon ':' separator")
                continue
            
            parts = line.split(':', 1)
            if len(parts) != 2:
                errors.append(f"Line {i}: Invalid format")
                continue
            
            id_type = parts[0].strip().lower()
            id_value = parts[1].strip()
            
            # Validate type
            valid_types = ['username', 'email', 'phone', 'domain']
            if id_type not in valid_types:
                errors.append(f"Line {i}: Invalid type '{id_type}'. Use: {', '.join(valid_types)}")
                continue
            
            # Validate value
            if not id_value:
                errors.append(f"Line {i}: Empty value")
                continue
            
            self.identifiers.append({
                'type': id_type,
                'value': id_value
            })
            
            preview_lines.append(f"✓ {id_type.upper()}: {id_value}")
        
        # Update preview
        if self.identifiers:
            self.preview_text.setPlainText('\n'.join(preview_lines))
            self.start_btn.setEnabled(True)
            
            if errors:
                error_msg = '\n'.join(errors)
                QMessageBox.warning(
                    self, 
                    "Parsing Warnings", 
                    f"Some lines had errors:\n\n{error_msg}\n\nValid identifiers: {len(self.identifiers)}"
                )
        else:
            self.preview_text.setPlainText("No valid identifiers found.")
            self.start_btn.setEnabled(False)
            
            if errors:
                error_msg = '\n'.join(errors)
                QMessageBox.critical(self, "Parsing Errors", f"Could not parse any identifiers:\n\n{error_msg}")
    
    def get_identifiers(self):
        """Return parsed identifiers"""
        return self.identifiers


# Test
if __name__ == "__main__":
    from PyQt6.QtWidgets import QApplication
    import sys
    
    app = QApplication(sys.argv)
    dialog = BatchInputDialog()
    
    if dialog.exec() == QDialog.DialogCode.Accepted:
        identifiers = dialog.get_identifiers()
        print("Identifiers to scan:")
        for i in identifiers:
            print(f"  {i['type']}: {i['value']}")
    
    sys.exit(0)
