# ui/main_window.py

from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QLabel, QLineEdit,
    QPushButton, QVBoxLayout, QHBoxLayout, QTabWidget, QTextEdit,
    QMessageBox, QFileDialog, QComboBox, QStatusBar, QProgressBar
)
from PyQt6.QtCore import QThread, QTimer, Qt
from PyQt6.QtGui import QFont, QShortcut, QKeySequence
from phonenumbers import number_type
from core.worker import Worker
import re, json, os
from datetime import datetime

from app.db import SessionLocal
from app.models import Finding

# ---------------- Helpers ----------------

def _fmt_int(val):
    if val is None:
        return "—"
    if isinstance(val, (int, float)):
        return f"{int(val):,}"
    s = str(val).strip()
    return s if s else "—"

def _txt(val):
    if val is None:
        return "—"
    s = str(val).strip()
    return s if s else "—"

# ---------------- Main Window ----------------

class MainWindow(QMainWindow):
    def __init__(self, db_manager):
        super().__init__()
        self.db_manager = db_manager
        self.current_suspect_id = None
        self.batch_identifiers = []
        self.batch_results = []
        self.current_batch_index = 0
        
        self.setWindowTitle("OSINT Profiler - Criminal Profiling Using OSINT")
        self.setGeometry(100, 100, 1200, 800)
        
        self.central = QWidget()
        self.setCentralWidget(self.central)
        self.layout = QVBoxLayout(self.central)
        
        # Input
        top = QHBoxLayout()
        
        # History dropdown
        self.history_combo = QComboBox()
        self.history_combo.addItem("📋 Recent Scans...")
        self.history_combo.setMinimumWidth(200)
        self.history_combo.currentIndexChanged.connect(self.on_history_selected)
        
        self.input = QLineEdit()
        self.input.setPlaceholderText("Enter username, email, domain, or phone…")
        self.btn = QPushButton("Start Scan")
        
        # Action buttons row 1
        self.graph_btn = QPushButton("Generate Graph")
        self.graph_btn.setEnabled(False)
        self.pdf_btn = QPushButton("Generate PDF Report")
        self.pdf_btn.setEnabled(False)
        self.timeline_btn = QPushButton("📅 View Timeline")
        self.timeline_btn.setEnabled(False)
        self.timeline_btn.setStyleSheet("background-color: #16A085; color: white; font-weight: bold;")
        self.export_btn = QPushButton("Export JSON")
        self.export_btn.setEnabled(False)
        self.export_btn.setStyleSheet("background-color: #27AE60; color: white; font-weight: bold;")
        
        top.addWidget(self.history_combo)
        top.addWidget(QLabel("Target:"))
        top.addWidget(self.input)
        top.addWidget(self.btn)
        top.addWidget(self.graph_btn)
        top.addWidget(self.pdf_btn)
        top.addWidget(self.timeline_btn)
        top.addWidget(self.export_btn)
        
        # Second row for batch and database buttons
        top2 = QHBoxLayout()
        
        self.batch_btn = QPushButton("Batch Scan (Multiple IDs)")
        self.batch_btn.setStyleSheet("background-color: #8E44AD; color: white; font-weight: bold;")
        
        self.unified_report_btn = QPushButton("Generate Unified Batch Report")
        self.unified_report_btn.setEnabled(False)
        self.unified_report_btn.setStyleSheet("background-color: #E67E22; color: white; font-weight: bold;")
        
        self.compare_btn = QPushButton("🔍 Compare Profiles")
        self.compare_btn.setStyleSheet("background-color: #9B59B6; color: white; font-weight: bold;")
        
        # NEW: View Logs button
        self.view_logs_btn = QPushButton("📋 View System Logs")
        self.view_logs_btn.setStyleSheet("background-color: #34495E; color: white; font-weight: bold;")
        
        self.view_db_btn = QPushButton("📊 View All Scans")
        self.view_db_btn.setStyleSheet("background-color: #3498DB; color: white; font-weight: bold;")
        
        top2.addWidget(self.batch_btn)
        top2.addWidget(self.unified_report_btn)
        top2.addWidget(self.compare_btn)
        top2.addWidget(self.view_logs_btn)
        top2.addStretch()
        top2.addWidget(self.view_db_btn)
        
        # Tabs
        self.tabs = QTabWidget()
        
        self.twitter_tab, self.twitter = self._tab()
        self.reddit_tab, self.reddit = self._tab()
        self.github_tab, self.github = self._tab()
        self.dark_tab, self.dark = self._tab()
        self.phone_tab, self.phone = self._tab()
        self.email_tab, self.email = self._tab()
        self.evidence_tab, self.evidence = self._tab()
        self.logs_tab, self.system_logs = self._tab()  # NEW: System Logs tab
        
        self.tabs.addTab(self.twitter_tab, "Twitter")
        self.tabs.addTab(self.reddit_tab, "Reddit")
        self.tabs.addTab(self.github_tab, "GitHub")
        self.tabs.addTab(self.dark_tab, "Dark Web")
        self.tabs.addTab(self.phone_tab, "Phone")
        self.tabs.addTab(self.email_tab, "Email / Domain")
        self.tabs.addTab(self.evidence_tab, "Evidence (All Sources)")
        self.tabs.addTab(self.logs_tab, "📋 System Logs")  # NEW tab
        
        # Log
        # Enhanced Log Display - Bigger & More Readable
        self.log = QTextEdit()
        self.log.setReadOnly(True)
        self.log.setMinimumHeight(150)  # Minimum size (can resize bigger)
        self.log.setMaximumHeight(400)  # Maximum size (prevents too big)
        self.log.setStyleSheet("""
            QTextEdit {
               background-color: #2C3E50;
               color: #ECF0F1;
               font-family: 'Consolas', 'Courier New', monospace;
               font-size: 11px;
               border: 2px solid #3498DB;
               padding: 8px;
              line-height: 1.4;
         }
                               """)
        self.log.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)  # Enable word wrap

        
        self.layout.addLayout(top)
        self.layout.addLayout(top2)
        # Create splitter for resizable log
        from PyQt6.QtWidgets import QSplitter

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(self.tabs)  # Tabs on top
        splitter.addWidget(self.log)   # Log on bottom
        splitter.setSizes([600, 200])  # Default: 75% tabs, 25% log
        splitter.setStretchFactor(0, 3)  # Tabs get more space
        splitter.setStretchFactor(1, 1)  # Log gets less space

        self.layout.addWidget(splitter)  # Add splitter instead of individual widgets

        
        # Status Bar
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        
        # Status label
        self.status_label = QLabel("Ready")
        self.status_label.setStyleSheet("color: #27AE60; font-weight: bold;")
        self.status_bar.addWidget(self.status_label)
        
        # Progress bar
        self.progress_bar = QProgressBar()
        self.progress_bar.setMaximumWidth(200)
        self.progress_bar.setVisible(False)
        self.status_bar.addPermanentWidget(self.progress_bar)
        
        # Database stats label
        self.db_stats_label = QLabel()
        self.db_stats_label.setStyleSheet("color: #7F8C8D;")
        self.status_bar.addPermanentWidget(self.db_stats_label)
        
        # Connect button signals
        self.btn.clicked.connect(self.start_scan)
        self.graph_btn.clicked.connect(self.generate_graph)
        self.pdf_btn.clicked.connect(self.generate_pdf_report)
        self.timeline_btn.clicked.connect(self.generate_timeline)
        self.export_btn.clicked.connect(self.export_results)
        self.batch_btn.clicked.connect(self.start_batch_scan)
        self.unified_report_btn.clicked.connect(self.generate_unified_report)
        self.compare_btn.clicked.connect(self.open_profile_comparison)
        self.view_logs_btn.clicked.connect(self.load_system_logs)  # NEW
        self.view_db_btn.clicked.connect(self.open_database_viewer)
        
        # Add tooltips to buttons
        self.btn.setToolTip("Start OSINT scan for entered target (Enter or Ctrl+N)")
        self.graph_btn.setToolTip("Generate interactive relationship graph (Ctrl+G)")
        self.pdf_btn.setToolTip("Generate professional PDF report (Ctrl+R)")
        self.timeline_btn.setToolTip("View chronological timeline of findings (Ctrl+T)")
        self.export_btn.setToolTip("Export results to JSON format (Ctrl+E)")
        self.batch_btn.setToolTip("Scan multiple targets automatically (Ctrl+B)")
        self.unified_report_btn.setToolTip("Generate combined report for all batch targets")
        self.compare_btn.setToolTip("Compare two profiles side-by-side")
        self.view_logs_btn.setToolTip("View detailed system logs from file")
        self.view_db_btn.setToolTip("View all scans in database (Ctrl+D)")
        self.history_combo.setToolTip("Select from recent scans")
        self.input.setToolTip("Enter username, email, domain, or phone number to scan")
        
        # Setup keyboard shortcuts
        self.setup_shortcuts()
        
        # Load search history on startup
        self.load_search_history()
        
        # Update database stats
        self.update_db_stats()
        
        # Set initial status
        self.update_status("Ready to scan", "ready")
        
        # Welcome message with config status
        try:
            from config.settings import (
                REDDIT_CLIENT_ID, TWITTER_BEARER_TOKEN, 
                GITHUB_TOKEN, HIBP_API_KEY, VERSION
            )
            
            self.log.append("="*70)
            self.log.append("🎯 OSINT PROFILER - Criminal Profiling Using OSINT")
            self.log.append(f"📌 Version {VERSION}")
            self.log.append("="*70)
            
            # Show API configuration status
            self.log.append("\n🔑 API Configuration Status:")
            
            # Check Reddit
            if REDDIT_CLIENT_ID and REDDIT_CLIENT_ID != "YOUR_CLIENT_ID_HERE":
                self.log.append("  ✅ Reddit API: Configured & Ready")
            else:
                self.log.append("  ❌ Reddit API: Not configured")
            
            # Check Twitter
            if TWITTER_BEARER_TOKEN and TWITTER_BEARER_TOKEN != "YOUR_TOKEN_HERE":
                self.log.append("  ✅ Twitter API: Configured & Ready")
            else:
                self.log.append("  ❌ Twitter API: Not configured (Nitter fallback active)")
            
            # Check GitHub
            if GITHUB_TOKEN and GITHUB_TOKEN != "YOUR_TOKEN_HERE":
                self.log.append("  ✅ GitHub API: Configured & Ready")
            else:
                self.log.append("  ❌ GitHub API: Not configured (Public API active)")
            
            # Check HIBP
            if HIBP_API_KEY and HIBP_API_KEY != "YOUR_HIBP_KEY_HERE":
                self.log.append("  ✅ HIBP API: Configured & Ready")
            else:
                self.log.append("  ❌ HIBP API: Not configured (Breach checks disabled)")
            
            # Summary message
            configured_apis = sum([
                bool(REDDIT_CLIENT_ID and REDDIT_CLIENT_ID != "YOUR_CLIENT_ID_HERE"),
                bool(TWITTER_BEARER_TOKEN and TWITTER_BEARER_TOKEN != "YOUR_TOKEN_HERE"),
                bool(GITHUB_TOKEN and GITHUB_TOKEN != "YOUR_TOKEN_HERE"),
                bool(HIBP_API_KEY and HIBP_API_KEY != "YOUR_HIBP_KEY_HERE")
            ])
            
            if configured_apis == 0:
                self.log.append("\n⚠️  No APIs configured - Limited functionality")
                self.log.append("   💡 Add API keys to config.ini for full features")
            elif configured_apis < 4:
                self.log.append(f"\n✅ {configured_apis}/4 APIs configured")
                self.log.append("   💡 Add more API keys to config.ini for full features")
            else:
                self.log.append("\n🎉 All APIs configured! Full functionality enabled!")
            
        except Exception as e:
            self.log.append("="*70)
            self.log.append("🎯 OSINT PROFILER - Criminal Profiling Using OSINT")
            self.log.append("="*70)
            self.log.append(f"\n⚠️  Config status unavailable: {e}")
        
        self.log.append("\n💡 Quick Start:")
        self.log.append("  1. Enter a username, email, domain, or phone number")
        self.log.append("  2. Click 'Start Scan' or press Enter")
        self.log.append("  3. Wait for scan to complete")
        self.log.append("  4. Generate reports, graphs, or timelines\n")
        self.log.append("⌨️  Keyboard Shortcuts:")
        self.log.append("  Ctrl+N: New scan | Ctrl+G: Graph | Ctrl+R: Report")
        self.log.append("  Ctrl+T: Timeline | Ctrl+E: Export | Ctrl+B: Batch")
        self.log.append("  Ctrl+D: Database | Ctrl+Q: Quit")
        self.log.append("="*70 + "\n")
    
    def setup_shortcuts(self):
        """Setup keyboard shortcuts"""
        # Ctrl+N or Enter - Start scan
        shortcut_new = QShortcut(QKeySequence("Ctrl+N"), self)
        shortcut_new.activated.connect(lambda: self.input.setFocus())
        
        shortcut_enter = QShortcut(QKeySequence("Return"), self.input)
        shortcut_enter.activated.connect(self.start_scan)
        
        # Ctrl+G - Generate graph
        shortcut_graph = QShortcut(QKeySequence("Ctrl+G"), self)
        shortcut_graph.activated.connect(self.generate_graph)
        
        # Ctrl+R - Generate PDF report
        shortcut_report = QShortcut(QKeySequence("Ctrl+R"), self)
        shortcut_report.activated.connect(self.generate_pdf_report)
        
        # Ctrl+T - Generate timeline
        shortcut_timeline = QShortcut(QKeySequence("Ctrl+T"), self)
        shortcut_timeline.activated.connect(self.generate_timeline)
        
        # Ctrl+E - Export JSON
        shortcut_export = QShortcut(QKeySequence("Ctrl+E"), self)
        shortcut_export.activated.connect(self.export_results)
        
        # Ctrl+B - Batch scan
        shortcut_batch = QShortcut(QKeySequence("Ctrl+B"), self)
        shortcut_batch.activated.connect(self.start_batch_scan)
        
        # Ctrl+D - Database viewer
        shortcut_db = QShortcut(QKeySequence("Ctrl+D"), self)
        shortcut_db.activated.connect(self.open_database_viewer)
        
        # Ctrl+L - View Logs
        shortcut_logs = QShortcut(QKeySequence("Ctrl+L"), self)
        shortcut_logs.activated.connect(self.load_system_logs)
        
        # Ctrl+Q - Quit
        shortcut_quit = QShortcut(QKeySequence("Ctrl+Q"), self)
        shortcut_quit.activated.connect(self.close)
    
    def _tab(self):
        w = QWidget()
        l = QVBoxLayout(w)
        t = QTextEdit()
        t.setReadOnly(True)
        l.addWidget(t)
        return w, t
    
    # ---------------- Status Bar Methods ----------------
    
    def update_status(self, message, status_type="info"):
        """Update status bar with message and color"""
        colors = {
            "ready": "#27AE60",     # Green
            "scanning": "#F39C12",   # Orange
            "success": "#27AE60",    # Green
            "error": "#E74C3C",      # Red
            "info": "#3498DB"        # Blue
        }
        
        color = colors.get(status_type, "#3498DB")
        self.status_label.setText(message)
        self.status_label.setStyleSheet(f"color: {color}; font-weight: bold;")
    
    def show_progress(self, visible=True, value=0):
        """Show/hide progress bar"""
        self.progress_bar.setVisible(visible)
        if visible:
            self.progress_bar.setValue(value)
    
    def update_db_stats(self):
        """Update database statistics in status bar"""
        try:
            from app.models import Suspect
            db = SessionLocal()
            try:
                total_scans = db.query(Suspect).count()
                total_findings = sum(len(s.findings) for s in db.query(Suspect).all())
                self.db_stats_label.setText(f"📊 Scans: {total_scans} | Findings: {total_findings}")
            finally:
                db.close()
        except Exception as e:
            self.db_stats_label.setText("📊 Stats unavailable")
    
    # ---------------- Scan ----------------
    
    def start_scan(self):
        target = self.input.text().strip()
        if not target:
            self.log.append("[!] Please enter a target.")
            self.update_status("Error: No target entered", "error")
            QMessageBox.warning(self, "Input Required", "Please enter a target identifier to scan.")
            return
        
        # Validate input
        try:
            from utils.validators import validate_input
            
            is_valid, detected_type, error = validate_input(target)
            
            if not is_valid:
                self.log.append(f"[!] Invalid input: {error}")
                self.update_status(f"Error: {error}", "error")
                QMessageBox.warning(self, "Invalid Input", f"Input validation failed:\n{error}")
                return
            
            self.log.append(f"[✓] Input validated as: {detected_type.upper()}")
        except Exception as e:
            self.log.append(f"[!] Validation warning: {e}")
        
        self.btn.setEnabled(False)
        self.graph_btn.setEnabled(False)
        self.pdf_btn.setEnabled(False)
        self.timeline_btn.setEnabled(False)
        self.export_btn.setEnabled(False)
        self.batch_btn.setEnabled(False)
        self.unified_report_btn.setEnabled(False)
        
        # Clear batch results for single scan
        self.batch_results = []
        self.batch_identifiers = []
        
        self._clear()
        
        self.log.append(f"--- STARTING SCAN FOR: {target} ---")
        self.update_status(f"Scanning: {target}...", "scanning")
        self.show_progress(True, 0)
        
        self.thread = QThread()
        self.worker = Worker()
        self.worker.moveToThread(self.thread)
        
        self.thread.started.connect(lambda: self.worker.run_scans(target))
        self.worker.progress.connect(self.on_scan_progress)
        self.worker.results_ready.connect(self.display_results)
        self.worker.finished.connect(self.finish)
        
        self.thread.start()
        
        # Animate progress bar
        self.animate_progress()
    
    def on_scan_progress(self, message):
        """Handle progress messages from worker"""
        self.log.append(message)
        
        # Update progress bar based on messages
        if "Twitter" in message:
            self.progress_bar.setValue(20)
        elif "Reddit" in message:
            self.progress_bar.setValue(40)
        elif "GitHub" in message:
            self.progress_bar.setValue(60)
        elif "Dark Web" in message or "Ahmia" in message:
            self.progress_bar.setValue(80)
        elif "complete" in message.lower():
            self.progress_bar.setValue(100)
    
    def animate_progress(self):
        """Animate progress bar during scan"""
        if self.progress_bar.isVisible() and self.progress_bar.value() < 100:
            current = self.progress_bar.value()
            if current < 15:
                self.progress_bar.setValue(current + 1)
            QTimer.singleShot(500, self.animate_progress)
    
    def _clear(self, clear_log=True):
        """Clear all tabs and optionally the log"""
        for box in (self.twitter, self.reddit, self.github, self.dark, self.phone, self.email, self.evidence):
           box.clear()
        if clear_log:
           self.log.clear()

    
    # ---------------- Results ----------------
    
    def display_results(self, all_data):
        # Store suspect_id
        self.current_suspect_id = all_data.get("_suspect_id")
        
        self.progress_bar.setValue(90)
        
        # -------- Twitter --------
        tw = all_data.get("twitter")
        if tw:
            self.twitter.append(f"Display name: {_txt(tw.get('display_name'))}")
            self.twitter.append(f"Bio: {_txt(tw.get('bio'))}")
            self.twitter.append(f"Followers: {_fmt_int(tw.get('followers'))}")
            self.twitter.append(f"Joined: {_txt(tw.get('joined'))}\n")
            
            tweets = tw.get("tweets") or []
            if tweets:
                self.twitter.append("Recent tweets:")
                for i, t in enumerate(tweets[:10], 1):
                    self.twitter.append(f"{i}. {t}")
            else:
                self.twitter.append("Recent tweets (0):")
        else:
            self.twitter.append("No Twitter data found.")
        
        # -------- Reddit --------
        rd = all_data.get("reddit")
        if rd:
            self.reddit.append(f"Total Karma: {_fmt_int(rd.get('total_karma'))}")
            if rd.get("creation_date"):
                self.reddit.append(f"Account Created: {_txt(rd.get('creation_date'))}")
            
            posts = rd.get("posts") or []
            comments = rd.get("comments") or []
            
            if posts:
                self.reddit.append("\nRecent posts:")
                for i, p in enumerate(posts[:10], 1):
                    self.reddit.append(f"{i}. {p}")
            
            if comments:
                self.reddit.append("\nRecent comments:")
                for i, c in enumerate(comments[:10], 1):
                    self.reddit.append(f"{i}. {c}")
        else:
            self.reddit.append("No Reddit data found.")
        
        # -------- GitHub --------
        gh = all_data.get("github")
        if gh and gh.get("profile"):
            p = gh["profile"]
            self.github.append(f"Name: {_txt(p.get('name'))}")
            self.github.append(f"Bio: {_txt(p.get('bio'))}")
            self.github.append(f"Location: {_txt(p.get('location'))}")
            self.github.append(f"Public Repos: {_fmt_int(p.get('public_repos'))}")
            self.github.append(f"Followers: {_fmt_int(p.get('followers'))}")
            self.github.append(f"Account Created: {_txt(p.get('account_created'))}\n")
            
            repos = gh.get("repos") or []
            if repos:
                self.github.append("Top repos:")
                for i, r in enumerate(repos[:10], 1):
                    self.github.append(
                        f"{i}. {r.get('name')} | Lang: {r.get('language')} | {r.get('description') or ''}"
                    )
            
            activity = gh.get("activity") or []
            if activity:
                self.github.append("\nRecent activity:")
                for i, a in enumerate(activity[:10], 1):
                    self.github.append(f"{i}. {a}")
        else:
            self.github.append("No GitHub data found.")
        
        # -------- Dark Web --------
        dw = all_data.get('dark_web')
        if dw and isinstance(dw, dict) and dw.get('findings'):
            findings = dw['findings']
            self.dark.append("=" * 50)
            self.dark.append(f"🌐 DARK WEB SCAN RESULTS")
            self.dark.append("=" * 50)
            self.dark.append(f"Target: {dw.get('identifier', 'N/A')}")
            self.dark.append(f"Total Findings: {len(findings)}")
            self.dark.append(f"Sources Checked: {', '.join(dw.get('sources_checked', []))}")
            self.dark.append("")
    
            for idx, finding in enumerate(findings, 1):
                self.dark.append(f"{idx}. {finding.get('source', 'Unknown Source')}")
                self.dark.append(f"   Type: {finding.get('type', 'N/A')}")
        
                title = finding.get('title', 'N/A')
                self.dark.append(f"   Title: {title}")
        
                desc = finding.get('description', '')
                if desc and desc != title:  # Don't repeat if description same as title
                    desc_display = desc[:150] + '...' if len(desc) > 150 else desc
                    self.dark.append(f"   Details: {desc_display}")
        
                if finding.get('url'):
                    self.dark.append(f"   URL: {finding['url']}")
        
                conf = finding.get('confidence', 'low').upper()
                conf_icon = "🔴" if conf == "HIGH" else "🟡" if conf == "MEDIUM" else "⚪"
                self.dark.append(f"   Confidence: {conf_icon} {conf}")
        
                if finding.get('note'):
                    self.dark.append(f"   Note: {finding['note']}")
        
                self.dark.append("")  # Blank line between findings
    
            # Add warning if Tor is needed
            if any('Tor proxy' in str(f.get('description', '')) for f in findings):
                self.dark.append("─" * 50)
                self.dark.append("⚠️  IMPORTANT NOTES:")
                self.dark.append("   • Some dark web sources require Tor Browser for full access")
                self.dark.append("   • Install Tor from: https://www.torproject.org/")
                self.dark.append("   • Ahmia.fi results are accessible without Tor")
                self.dark.append("─" * 50)
        
        elif dw and dw.get('error'):
            self.dark.append("Dark Web Scan Error:")
            self.dark.append(f"⚠️ {dw['error']}")
        else:
            self.dark.append("=" * 50)
            self.dark.append("🌐 DARK WEB SCAN RESULTS")
            self.dark.append("=" * 50)
            self.dark.append("")
            self.dark.append("No dark web mentions found for this target.")
            self.dark.append("")
            self.dark.append("This is good news! It means:")
            self.dark.append("  ✓ No leaked data found on dark web")
            self.dark.append("  ✓ No paste site mentions detected")
            self.dark.append("  ✓ No breach database references")
            self.dark.append("")
            self.dark.append("Note: Dark web scanning coverage:")
            self.dark.append("  • Ahmia.fi (Tor search engine - clearnet accessible)")
            self.dark.append("  • OnionLand (requires Tor proxy)")
            self.dark.append("  • Torch (requires Tor proxy)")
            self.dark.append("  • Dark paste sites")
            self.dark.append("  • Breach monitoring")

        
        # ============ PHONE TAB ============
        phone_data = all_data.get("phone", {})
        phone_text = []

        # Header
        phone_text.append("="*60)
        phone_text.append("PHONE OSINT RESULTS")
        phone_text.append("="*60)
 
        # Normalized Info
        norm = phone_data.get("normalized", {})
        if norm:
          phone_text.append("\n📱 NORMALIZED INFO:")
          phone_text.append(f"  International: {norm.get('international', 'N/A')}")
          phone_text.append(f"  E164 Format: {norm.get('e164', 'N/A')}")
          phone_text.append(f"  National: {norm.get('national', 'N/A')}")
          phone_text.append(f"  Country Code: {norm.get('country_code', 'N/A')}")
          phone_text.append(f"  Local Number: {norm.get('local', 'N/A')}")

        # Validity
        validity = phone_data.get("validity", {})
        if validity:
          phone_text.append("\n✅ VALIDITY:")
          phone_text.append(f"  Is Valid: {validity.get('is_valid', 'N/A')}")
          phone_text.append(f"  Is Possible: {validity.get('is_possible', 'N/A')}")
          number_type = validity.get('number_type', '')
          type_name = {0: "Fixed Line", 1: "Mobile", 2: "Fixed Line or Mobile"}.get(number_type, "Unknown")
          phone_text.append(f"  Number Type: {type_name}")

        # Carrier Info
        carrier = phone_data.get("carrier_info", {})
        if carrier:
         phone_text.append("\n📡 CARRIER INFO:")
         phone_text.append(f"  Carrier Name: {carrier.get('carrier_name', 'Unknown')}")
         phone_text.append(f"  Line Type: {carrier.get('type', 'Unknown')}")

         # Location Info
        location = phone_data.get("location_info", {})
        if location:
         phone_text.append("\n🌍 LOCATION INFO:")
         phone_text.append(f"  Region: {location.get('region', 'Unknown')}")
         phone_text.append(f"  Country Code: {location.get('country_code', 'Unknown')}")

        # Timezone Info
        timezone_data = phone_data.get("timezone_info", {})
        if timezone_data:
         phone_text.append("\n🕐 TIMEZONE INFO:")
         phone_text.append(f"  Primary Timezone: {timezone_data.get('primary_timezone', 'Unknown')}")
         timezones = timezone_data.get('timezones', [])
         if timezones:
          phone_text.append(f"  All Timezones: {', '.join(timezones)}")

        # Social Media Hints
        social_mentions = phone_data.get("social_mentions", [])
        if social_mentions:
         phone_text.append("\n🔗 SOCIAL MEDIA HINTS:")
         for i, social in enumerate(social_mentions, 1):
          platform = social.get('platform', 'Unknown')
          profile = social.get('possible_profile', 'N/A')
          phone_text.append(f"  {i}. [{platform}] {profile}")

        # Web Mentions
        web_mentions = phone_data.get("web_mentions", [])
        if web_mentions:
         phone_text.append("\n🌐 WEB MENTIONS:")
         for i, mention in enumerate(web_mentions[:5], 1):  # Show top 5
          title = mention.get('title', 'No title')
          url = mention.get('url', 'No URL')
          phone_text.append(f"  {i}. {title}")
          if url != 'No URL':
            phone_text.append(f"     URL: {url}")

         # Truecaller Data (if available)
        truecaller = phone_data.get("truecaller_data", {})
        if truecaller and not truecaller.get("error"):
         phone_text.append("\n📞 TRUECALLER DATA:")
         phone_text.append(f"  Name: {truecaller.get('name', 'Unknown')}")
         phone_text.append(f"  Trust Score: {truecaller.get('score', 'N/A')}")
         phone_text.append(f"  Spam Score: {truecaller.get('spam_score', 'N/A')}")
         phone_text.append(f"  Spam Type: {truecaller.get('spam_type', 'None')}")
         phone_text.append(f"  Verified: {truecaller.get('verified', False)}")

         # Error handling
        if phone_data.get("error"):
         phone_text.append(f"\n⚠️ ERROR: {phone_data['error']}")

        # No data message
        if not phone_data or (not norm and not carrier and not location):
         phone_text.append("\n⚠️ No phone data available")
         phone_text.append("This may happen if:")
         phone_text.append("  - Number format is invalid")
         phone_text.append("  - Phone profiler encountered an error")
         phone_text.append("  - Network connection failed")

        phone_text.append("\n" + "="*60)
        self.phone.setText("\n".join(phone_text))

        
        # -------- Email / Domain --------
        em = all_data.get("email") or all_data.get("domain")
        if em:
            self.email.append("--- Email / Domain Profile ---")
            
            who = em.get("whois_info")
            if who:
                self.email.append(f"Registrar: {getattr(who, 'registrar', '—')}")
                self.email.append(f"Creation Date: {getattr(who, 'creation_date', '—')}")
            
            mx = em.get("mx_records") or []
            if mx:
                self.email.append("\nMX Records:")
                for m in mx:
                    self.email.append(f"- {m}")
        
        # -------- Evidence --------
        self._load_evidence()
        
        self.progress_bar.setValue(100)
    
    # ---------------- Evidence ----------------
    
    def _load_evidence(self):
        if not self.current_suspect_id:
            self.evidence.append("No evidence for this scan.")
            return
        
        db = SessionLocal()
        try:
            rows = (
                db.query(Finding)
                .filter(Finding.suspect_id == self.current_suspect_id)
                .order_by(Finding.captured_at.desc())
                .all()
            )
            
            self.evidence.append(f"Total findings: {len(rows)}\n")
            
            for r in rows:
                line = f"[{r.source_name}] {r.type} → {r.value}"
                if r.source_url:
                    line += f"\n  {r.source_url}"
                self.evidence.append(line + "\n")
        finally:
            db.close()
    
    def finish(self):
        self.thread.quit()
        self.thread.wait()
        self.btn.setEnabled(True)
        self.graph_btn.setEnabled(True)
        self.pdf_btn.setEnabled(True)
        self.timeline_btn.setEnabled(True)
        self.export_btn.setEnabled(True)
        self.batch_btn.setEnabled(True)
        
        # Update timeline button text based on context
        if self.batch_results and len(self.batch_results) > 1:
            self.timeline_btn.setText(f"📅 View Batch Timeline ({len(self.batch_results)} targets)")
        else:
            self.timeline_btn.setText("📅 View Timeline")
        
        # Don't enable unified report unless we have batch results
        if self.batch_results:
            self.unified_report_btn.setEnabled(True)
        
        # Hide progress bar
        self.show_progress(False)
        
        # Update status
        self.update_status("Scan completed successfully!", "success")
        
        # Refresh history after scan completes
        self.refresh_history()
        
        # Update database stats
        self.update_db_stats()
        
        # Reset status after 3 seconds
        QTimer.singleShot(3000, lambda: self.update_status("Ready", "ready"))
    
    # ---------------- Graph Generation ----------------
    
    def generate_graph(self):
     """Generate graph - automatically detects single vs batch scan"""
     # Check if we have batch results with multiple targets
     if self.batch_results and len(self.batch_results) > 1:
        # BATCH GRAPH
        self.log.append(f"\n[*] Generating BATCH graph for {len(self.batch_results)} targets...")
        self.update_status(f"Generating batch graph...", "info")
        self.graph_btn.setEnabled(False)
        
        try:
            from modules.graph_generator import generate_batch_graph
            import webbrowser
            
            suspect_ids = [r['suspect_id'] for r in self.batch_results]
            output_path = generate_batch_graph(suspect_ids)
            
            full_path = os.path.abspath(output_path)
            webbrowser.open(f"file://{full_path}")
            
            self.log.append(f"[✓] Batch graph generated!")
            self.log.append(f"[→] File: {output_path}")
            self.update_status("Batch graph generated!", "success")
        except Exception as e:
            self.log.append(f"[X] Graph generation failed: {e}")
            self.update_status("Graph generation failed", "error")
            import traceback
            self.log.append(traceback.format_exc())
        finally:
            self.graph_btn.setEnabled(True)
            
     elif self.current_suspect_id:
        # SINGLE GRAPH
        self.log.append("\n[*] Generating relationship graph...")
        self.update_status("Generating graph...", "info")
        self.graph_btn.setEnabled(False)
        
        try:
            from modules.graph_generator import generate_graph
            import webbrowser
            
            output_path = generate_graph(self.current_suspect_id)
            
            full_path = os.path.abspath(output_path)
            webbrowser.open(f"file://{full_path}")
            
            self.log.append(f"[✓] Graph generated: {output_path}")
            self.update_status("Graph generated!", "success")
        except Exception as e:
            self.log.append(f"[X] Graph generation failed: {e}")
            self.update_status("Graph generation failed", "error")
            import traceback
            self.log.append(traceback.format_exc())
        finally:
            self.graph_btn.setEnabled(True)
     else:
        self.log.append("[!] No scan data available.")
        from PyQt6.QtWidgets import QMessageBox
        QMessageBox.warning(self, "No Data", "Please complete a scan first!")

    
    # ---------------- PDF Report Generation ----------------
    
    def generate_pdf_report(self):
        """Generate professional PDF report"""
        if not self.current_suspect_id:
            self.log.append("[!] No scan data to export. Run a scan first.")
            self.update_status("Error: No scan data available", "error")
            QMessageBox.warning(self, "No Data", "Please complete a scan first before generating a report.")
            return
        
        self.log.append("\n[*] Generating PDF report...")
        self.update_status("Generating PDF report...", "info")
        self.pdf_btn.setEnabled(False)
        
        try:
            from modules.pdf_report import generate_pdf_report
            import webbrowser
            
            # Generate PDF
            output_path = generate_pdf_report(self.current_suspect_id)
            
            # Open in default PDF viewer
            full_path = os.path.abspath(output_path)
            webbrowser.open(full_path)
            
            self.log.append(f"[✓] PDF report generated and opened!")
            self.log.append(f"[→] File saved at: {output_path}")
            self.update_status("PDF report generated successfully!", "success")
            QTimer.singleShot(3000, lambda: self.update_status("Ready", "ready"))
            
        except Exception as e:
            self.log.append(f"[X] PDF generation failed: {e}")
            self.update_status("PDF generation failed", "error")
            QMessageBox.critical(self, "Error", f"Failed to generate PDF:\n{str(e)}")
            import traceback
            self.log.append(traceback.format_exc())
        finally:
            self.pdf_btn.setEnabled(True)
    
    # ---------------- Timeline Generation (SMART) ----------------
    
    def generate_timeline(self):
        """Generate timeline with filter options - automatically detects single vs batch scan"""
        from PyQt6.QtWidgets import QMessageBox
        
        # Ask user if they want to filter
        msg = QMessageBox(self)
        msg.setIcon(QMessageBox.Icon.Question)
        msg.setWindowTitle("Timeline Options")
        msg.setText("Choose timeline display mode:")
        
        all_btn = msg.addButton("Show All Findings", QMessageBox.ButtonRole.ActionRole)
        filter_btn = msg.addButton("High Confidence Only", QMessageBox.ButtonRole.ActionRole)
        cancel_btn = msg.addButton(QMessageBox.StandardButton.Cancel)
        
        msg.exec()
        
        # Check if cancelled
        if msg.clickedButton() == cancel_btn:
            return
        
        # Determine filter setting
        use_filter = (msg.clickedButton() == filter_btn)
        
        # Check if we have batch results with multiple targets
        if self.batch_results and len(self.batch_results) > 1:
            # BATCH TIMELINE
            self.log.append(f"\n[*] Generating {'FILTERED' if use_filter else 'COMPLETE'} batch timeline for {len(self.batch_results)} targets...")
            self.update_status(f"Generating batch timeline...", "info")
            self.timeline_btn.setEnabled(False)
            
            try:
                from modules.timeline_generator import format_combined_timeline_html
                import webbrowser
                
                suspect_ids = [r['suspect_id'] for r in self.batch_results]
                output_path = format_combined_timeline_html(suspect_ids, filter_confidence=use_filter)
                
                full_path = os.path.abspath(output_path)
                webbrowser.open(f"file://{full_path}")
                
                self.log.append(f"[✓] Batch timeline generated!")
                self.log.append(f"[→] {'Showing high/medium confidence only' if use_filter else 'Showing all findings'}")
                self.log.append(f"[→] File: {output_path}")
                self.update_status("Timeline generated!", "success")
            except Exception as e:
                self.log.append(f"[X] Timeline failed: {e}")
                self.update_status("Timeline generation failed", "error")
                import traceback
                self.log.append(traceback.format_exc())
            finally:
                self.timeline_btn.setEnabled(True)
                
        elif self.current_suspect_id:
            # SINGLE TIMELINE
            self.log.append(f"\n[*] Generating {'FILTERED' if use_filter else 'COMPLETE'} timeline...")
            self.update_status("Generating timeline...", "info")
            self.timeline_btn.setEnabled(False)
            
            try:
                from modules.timeline_generator import format_timeline_html
                import webbrowser
                
                output_path = format_timeline_html(self.current_suspect_id, filter_confidence=use_filter)
                
                full_path = os.path.abspath(output_path)
                webbrowser.open(f"file://{full_path}")
                
                self.log.append(f"[✓] Timeline generated!")
                self.log.append(f"[→] {'Showing high/medium confidence only' if use_filter else 'Showing all findings'}")
                self.log.append(f"[→] File: {output_path}")
                self.update_status("Timeline generated!", "success")
            except Exception as e:
                self.log.append(f"[X] Timeline failed: {e}")
                self.update_status("Timeline generation failed", "error")
                import traceback
                self.log.append(traceback.format_exc())
            finally:
                self.timeline_btn.setEnabled(True)
        else:
            self.log.append("[!] No scan data available.")
            QMessageBox.warning(self, "No Data", "Please complete a scan first!")

    
    # ---------------- Export JSON ----------------
    
    def export_results(self):
        """Export current scan results to JSON"""
        if not self.current_suspect_id:
            self.update_status("Error: No scan data available", "error")
            QMessageBox.warning(self, "No Data", "Please complete a scan first!")
            return
        
        try:
            from modules.json_exporter import export_to_json
            
            self.update_status("Exporting to JSON...", "info")
            
            # Ask user for save location
            default_name = f"OSINT_Export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            filepath, _ = QFileDialog.getSaveFileName(
                self,
                "Save JSON Export",
                default_name,
                "JSON Files (*.json)"
            )
            
            if not filepath:  # User cancelled
                self.update_status("Export cancelled", "info")
                return
            
            # Get output directory from filepath
            output_dir = os.path.dirname(filepath)
            
            # Export to JSON
            result_path = export_to_json(self.current_suspect_id, output_dir)
            
            # Show success message
            QMessageBox.information(
                self,
                "Export Successful",
                f"Results exported to:\n{result_path}"
            )
            
            self.log.append(f"\n[✓] Exported to: {result_path}")
            self.update_status("Export completed successfully!", "success")
            QTimer.singleShot(3000, lambda: self.update_status("Ready", "ready"))
            
        except Exception as e:
            self.update_status("Export failed", "error")
            QMessageBox.critical(
                self,
                "Export Failed",
                f"Error exporting results:\n{str(e)}"
            )
            self.log.append(f"[X] Export failed: {e}")
    
    # ---------------- Search History ----------------
    
    def load_search_history(self):
        """Load recent scans into history dropdown"""
        try:
            from modules.search_history import get_recent_scans
            
            # Clear existing items except first one
            while self.history_combo.count() > 1:
                self.history_combo.removeItem(1)
            
            # Load recent scans
            history = get_recent_scans(10)
            
            for scan in history:
                self.history_combo.addItem(
                    scan['display_text'],
                    userData=scan  # Store full scan data
                )
            
        except Exception as e:
            print(f"Failed to load history: {e}")
    
    def on_history_selected(self, index):
        """Handle history dropdown selection"""
        if index == 0:  # First item is placeholder
            return
        
        # Get selected scan data
        scan_data = self.history_combo.itemData(index)
        
        if scan_data:
            # Fill input with selected value
            self.input.setText(scan_data['input_value'])
            
            # Reset dropdown to placeholder
            self.history_combo.setCurrentIndex(0)
            
            self.log.append(f"[📋] Loaded from history: {scan_data['input_value']} ({scan_data['findings_count']} findings)")
            self.update_status(f"Loaded: {scan_data['input_value']}", "info")
    
    def refresh_history(self):
        """Refresh history dropdown after scan completes"""
        self.load_search_history()
    
    # ---------------- Profile Comparison ----------------
    
    def open_profile_comparison(self):
        """Open profile comparison dialog"""
        from ui.profile_comparison_dialog import ProfileComparisonDialog
        
        self.update_status("Opening profile comparison...", "info")
        dialog = ProfileComparisonDialog(self)
        dialog.exec()
        
        self.log.append("[🔍] Profile comparison closed")
        self.update_status("Ready", "ready")
    
    # ---------------- Database Viewer ----------------
    
    def open_database_viewer(self):
        """Open database viewer dialog"""
        from ui.database_viewer import DatabaseViewerDialog
        
        self.update_status("Opening database viewer...", "info")
        dialog = DatabaseViewerDialog(self)
        dialog.exec()
        
        # Refresh history after dialog closes (in case scans were deleted)
        self.refresh_history()
        self.update_db_stats()
        self.log.append("[📊] Database viewer closed")
        self.update_status("Ready", "ready")
    
    # ---------------- System Logs Viewer ----------------
    
    def load_system_logs(self):
        """Load and display system logs from file"""
        try:
            from config.settings import LOGS_DIR
            from datetime import datetime
            
            # Get today's log file
            today = datetime.now().strftime("%Y%m%d")
            log_file = LOGS_DIR / f"osint_{today}.log"
            
            # Also check main log file
            main_log_file = LOGS_DIR / "osint_profiler.log"
            
            self.system_logs.clear()
            self.system_logs.append("="*70)
            self.system_logs.append("📋 SYSTEM LOGS")
            self.system_logs.append("="*70)
            self.system_logs.append(f"Log files location: {LOGS_DIR}\n")
            
            logs_found = False
            
            # Read today's log
            if log_file.exists():
                self.system_logs.append(f"\n--- Today's Log ({today}) ---\n")
                with open(log_file, 'r', encoding='utf-8') as f:
                    content = f.read()
                    if content:
                        self.system_logs.append(content)
                        logs_found = True
                    else:
                        self.system_logs.append("(No logs yet today)")
            
            # Read main log file
            if main_log_file.exists() and main_log_file != log_file:
                self.system_logs.append(f"\n\n--- Main Log File ---\n")
                with open(main_log_file, 'r', encoding='utf-8') as f:
                    content = f.read()
                    # Show last 100 lines only
                    lines = content.split('\n')
                    if len(lines) > 100:
                        self.system_logs.append(f"(Showing last 100 lines of {len(lines)} total)\n")
                        content = '\n'.join(lines[-100:])
                    self.system_logs.append(content)
                    logs_found = True
            
            if not logs_found:
                self.system_logs.append("\n⚠️  No log files found yet.")
                self.system_logs.append("Logs will be created when you perform scans.")
            
            self.system_logs.append("\n" + "="*70)
            self.system_logs.append("💡 Tip: Logs are automatically saved to the logs/ folder")
            self.system_logs.append("   Use Ctrl+L to refresh this view")
            self.system_logs.append("="*70)
            
            # Switch to logs tab
            self.tabs.setCurrentWidget(self.logs_tab)
            
            self.log.append("[📋] System logs loaded and displayed in 'System Logs' tab")
            self.update_status("System logs loaded", "info")
            
        except Exception as e:
            self.system_logs.clear()
            self.system_logs.append(f"❌ Error loading logs: {e}")
            QMessageBox.warning(self, "Error", f"Failed to load system logs:\n{str(e)}")
    
    # ---------------- Automatic Batch Scan ----------------
    
    def start_batch_scan(self):
        """Open batch input dialog and run comprehensive automatic scan"""
        from ui.batch_input_dialog import BatchInputDialog
        
        dialog = BatchInputDialog(self)
        
        if dialog.exec() == dialog.DialogCode.Accepted:
            identifiers = dialog.get_identifiers()
            
            if not identifiers:
                self.log.append("[!] No identifiers to scan.")
                self.update_status("Batch scan cancelled", "info")
                return
            
            # Disable all buttons during batch scan
            self.btn.setEnabled(False)
            self.graph_btn.setEnabled(False)
            self.pdf_btn.setEnabled(False)
            self.timeline_btn.setEnabled(False)
            self.export_btn.setEnabled(False)
            self.batch_btn.setEnabled(False)
            self.unified_report_btn.setEnabled(False)
            
            self.log.clear()
            self.log.append(f"\n{'='*70}")
            self.log.append(f"🚀 AUTOMATIC BATCH SCAN STARTED - {len(identifiers)} TARGETS 🚀")
            self.log.append(f"{'='*70}\n")
            
            self.update_status(f"Batch scanning {len(identifiers)} targets...", "scanning")
            self.show_progress(True, 0)
            
            # Store batch identifiers
            self.batch_identifiers = identifiers
            self.batch_results = []
            self.current_batch_index = 0
            
            # Start first scan
            self._run_next_batch_scan()
    
    def _run_next_batch_scan(self):
        """Run next scan in batch queue"""
        if self.current_batch_index >= len(self.batch_identifiers):
            # All scans complete
            self._batch_scan_complete()
            return
        
        # Get current identifier
        identifier = self.batch_identifiers[self.current_batch_index]
        
        # Update progress
        progress = int((self.current_batch_index / len(self.batch_identifiers)) * 100)
        self.progress_bar.setValue(progress)
        self.update_status(f"Batch: {self.current_batch_index + 1}/{len(self.batch_identifiers)} - {identifier['value']}", "scanning")
        
        self.log.append(f"\n📍 [{self.current_batch_index + 1}/{len(self.batch_identifiers)}] Scanning: {identifier['type'].upper()} = {identifier['value']}")
        self.log.append("-" * 70)
        
        # Set input and start scan
        self.input.setText(identifier['value'])
        
        # Clear tabs before starting new batch scan
        # self._clear(clear_log=False)
        
        # Create worker thread
        self.thread = QThread()
        self.worker = Worker()
        self.worker.moveToThread(self.thread)
        
        # Connect signals
        self.thread.started.connect(lambda: self.worker.run_scans(identifier['value']))
        self.worker.progress.connect(self.on_scan_progress)  # ✅ FIXED: Only one connection (no duplicates)
        self.worker.results_ready.connect(self._handle_batch_result)
        self.worker.finished.connect(self._batch_scan_finished)
        
        # Start thread
        self.thread.start()
    
    def _handle_batch_result(self, result_data):
        """Handle individual batch scan result"""
        # Add separator in tabs for batch scans (not first scan)
        if self.current_batch_index > 0:
            separator = f"\n{'='*70}\n📍 TARGET {self.current_batch_index + 1}: {self.batch_identifiers[self.current_batch_index]['value'].upper()}\n{'='*70}\n"
            for box in (self.twitter, self.reddit, self.github, self.dark, self.phone, self.email, self.evidence):
                box.append(separator)
        
        # Display results in tabs
        self.display_results(result_data)
        
        # Store suspect ID
        if result_data.get("_suspect_id"):
            self.batch_results.append({
                'identifier': self.batch_identifiers[self.current_batch_index],
                'suspect_id': result_data["_suspect_id"]
            })
    
    def _batch_scan_finished(self):
        """Called when individual scan finishes"""
        self.thread.quit()
        self.thread.wait()
        
        self.log.append(f"✅ Scan {self.current_batch_index + 1}/{len(self.batch_identifiers)} completed\n")
        
        # Move to next scan
        self.current_batch_index += 1
        
        # Wait 2 seconds then run next scan
        QTimer.singleShot(2000, self._run_next_batch_scan)
    
    def _batch_scan_complete(self):
        """Called when all batch scans complete"""
        self.log.append(f"\n{'='*70}")
        self.log.append(f"🎉🎉🎉 ALL BATCH SCANS COMPLETED SUCCESSFULLY! 🎉🎉🎉")
        self.log.append(f"{'='*70}\n")
        self.log.append(f"📊 Total scans completed: {len(self.batch_results)}")
        self.log.append("\n📋 Scan Results Summary:")
        
        for i, result in enumerate(self.batch_results, 1):
            ident = result['identifier']
            self.log.append(f"  {i}. {ident['type'].upper()}: {ident['value']} → Suspect ID: {result['suspect_id']}")
        
        self.log.append("\n💡 Next Steps:")
        self.log.append("  • Click 'View Batch Timeline' to see COMBINED timeline of all targets")
        self.log.append("  • Click 'Generate Unified Batch Report' for combined intelligence report")
        self.log.append("  • Use 'Generate Graph' for individual scan visualization")
        self.log.append("  • Use 'Generate PDF Report' for individual scan report")
        self.log.append("  • Use 'Export JSON' for machine-readable data export")
        self.log.append("  • Use 'Compare Profiles' to analyze similarities between suspects")
        
        # Hide progress
        self.show_progress(False)
        
        # Update status
        self.update_status(f"Batch scan complete! {len(self.batch_results)} targets scanned", "success")
        
        # Re-enable buttons
        self.btn.setEnabled(True)
        self.graph_btn.setEnabled(True)
        self.pdf_btn.setEnabled(True)
        self.timeline_btn.setEnabled(True)
        self.export_btn.setEnabled(True)
        self.batch_btn.setEnabled(True)
        self.unified_report_btn.setEnabled(True)
        
        # Update timeline button text for batch
        self.timeline_btn.setText(f"📅 View Batch Timeline ({len(self.batch_results)} targets)")
        
        # Update database stats
        self.update_db_stats()
    
    # ---------------- Unified Batch Report ----------------
    
    def generate_unified_report(self):
        """Generate unified PDF report combining all batch scan results"""
        if not self.batch_results:
            self.log.append("[!] No batch scan results available. Run a batch scan first.")
            self.update_status("Error: No batch results available", "error")
            QMessageBox.warning(self, "No Data", "Please complete a batch scan first!")
            return
        
        self.log.append("\n[*] Generating unified batch report...")
        self.update_status("Generating unified batch report...", "info")
        self.unified_report_btn.setEnabled(False)
        
        try:
            from modules.unified_batch_report import generate_unified_batch_report
            import webbrowser
            
            # Extract suspect IDs
            suspect_ids = [r['suspect_id'] for r in self.batch_results]
            
            # Generate unified report
            output_path = generate_unified_batch_report(suspect_ids, self.batch_identifiers)
            
            # Open in default PDF viewer
            full_path = os.path.abspath(output_path)
            webbrowser.open(full_path)
            
            self.log.append(f"[✓] Unified batch report generated and opened!")
            self.log.append(f"[→] File saved at: {output_path}")
            self.log.append(f"[→] Combined data from {len(suspect_ids)} scans into one comprehensive profile")
            self.update_status("Unified report generated successfully!", "success")
            QTimer.singleShot(3000, lambda: self.update_status("Ready", "ready"))
            
        except Exception as e:
            self.log.append(f"[X] Unified report generation failed: {e}")
            self.update_status("Unified report generation failed", "error")
            QMessageBox.critical(self, "Error", f"Failed to generate unified report:\n{str(e)}")
            import traceback
            self.log.append(traceback.format_exc())
        finally:
            self.unified_report_btn.setEnabled(True)
