"""
In-app settings editor panel.
Reads / writes config.ini sections for API keys, scan settings, and feature flags.
"""

from __future__ import annotations

import configparser
import os

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QCheckBox,
    QDoubleSpinBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

# ── colours (matching main_window Frosted Cream & Sage palette) ───────────
_BG = "#E0DCD1"
_PANEL = "#F5F4F0"
_ACCENT = "#97A396"
_ACCENT2 = "#BFAEDF"
_BORDER = "#C5C0B5"
_SUCCESS = "#97A396"
_ALERT = "#A04848"
_MIDTEXT = "#3A3A3A"
_DIMTEXT = "#606060"
_MAIN = "#2A2A2A"

_CONFIG_PATH = os.path.join(os.path.dirname(__file__), "..", "config.ini")

_SECTION_CSS = f"""
QFrame {{
    background: {_PANEL};
    border-top: 4px solid #FFFFFF;
    border-left: 4px solid #F8F8F6;
    border-bottom: 4px solid #6A6560;
    border-right: 4px solid #787270;
    border-radius: 10px;
}}
"""

_LABEL_CSS = f"color: {_MAIN}; font-size: 13px; font-weight: 900; font-family: Consolas;"
_INPUT_CSS = f"""
QLineEdit {{
    background: {_BG};
    color: {_MAIN};
    border-top: 4px solid #8A8580;
    border-left: 4px solid #929088;
    border-bottom: 4px solid #FFFFFF;
    border-right: 4px solid #F8F8F6;
    border-radius: 6px;
    font-family: Consolas;
    font-size: 14px;
    font-weight: 900;
    padding: 6px 10px;
}}
QLineEdit:focus {{
    border-top: 4px solid #4A5F4E;
    border-left: 4px solid #5A6F5E;
    border-bottom: 4px solid #C5D5C8;
    border-right: 4px solid #BCCFC0;
}}
"""
_CHECK_CSS = f"""
QCheckBox {{
    color: {_MAIN};
    font-family: Consolas;
    font-size: 14px;
    font-weight: 900;
    spacing: 10px;
}}
QCheckBox::indicator {{
    width: 18px; height: 18px;
    border-top: 3px solid #8A8580;
    border-left: 3px solid #929088;
    border-bottom: 3px solid #FFFFFF;
    border-right: 3px solid #F8F8F6;
    border-radius: 4px;
    background: {_BG};
}}
QCheckBox::indicator:checked {{
    background: {_ACCENT};
    border-top: 3px solid #C5D5C8;
    border-left: 3px solid #BCCFC0;
    border-bottom: 3px solid #3A5040;
    border-right: 3px solid #4A6050;
}}
"""
_BTN_SAVE = """
QPushButton {
    background: #F5F4F0;
    color: #C58C5A; font-weight: 900; font-size: 14px; font-family: Consolas;
    border-top: 4px solid #FFFFFF; border-left: 4px solid #F8F8F6;
    border-bottom: 4px solid #5A3210; border-right: 4px solid #6A4220;
    border-radius: 8px; padding: 10px 28px;
}
QPushButton:hover {
    background: #E8E5DC;
    border-top: 4px solid #FFFFFF; border-left: 4px solid #F8F8F6;
    border-bottom: 4px solid #6A4A20; border-right: 4px solid #7A5A30;
}
QPushButton:pressed {
    background: #DDD9CE;
    border-top: 4px solid #5A3210; border-left: 4px solid #6A4220;
    border-bottom: 4px solid #FFFFFF; border-right: 4px solid #F8F8F6;
}
"""
_BTN_SEC = f"""
QPushButton {{
    background: #F5F4F0; color: {_ACCENT}; font-size: 13px; font-family: Consolas;
    border-top: 4px solid #FFFFFF; border-left: 4px solid #F8F8F6;
    border-bottom: 4px solid #3A5040; border-right: 4px solid #4A604E;
    border-radius: 7px; padding: 8px 18px; font-weight: 900;
}}
QPushButton:hover {{
    background: #E8E5DC;
    border-top: 4px solid #FFFFFF; border-left: 4px solid #F8F8F6;
    border-bottom: 4px solid #4A6050; border-right: 4px solid #5A7060;
}}
QPushButton:pressed {{
    background: #DDD9CE;
    border-top: 4px solid #3A5040; border-left: 4px solid #4A604E;
    border-bottom: 4px solid #FFFFFF; border-right: 4px solid #F8F8F6;
}}
"""


def _section_header(text: str) -> QLabel:
    lbl = QLabel(text)
    lbl.setStyleSheet(
        f"color: {_ACCENT}; font-size: 14px; font-weight: 900; "
        f"font-family: Consolas; letter-spacing: 2px;"
    )
    return lbl


class _SectionFrame(QFrame):
    def __init__(self, title: str, parent=None):
        super().__init__(parent)
        self.setStyleSheet(_SECTION_CSS)
        self._outer = QVBoxLayout(self)
        self._outer.setContentsMargins(14, 10, 14, 12)
        self._outer.setSpacing(8)
        self._outer.addWidget(_section_header(title))

    def add_row(self, label: str, widget) -> None:
        row = QHBoxLayout()
        row.setSpacing(10)
        lbl = QLabel(label)
        lbl.setFixedWidth(200)
        lbl.setStyleSheet(_LABEL_CSS)
        row.addWidget(lbl)
        row.addWidget(widget, stretch=1)
        self._outer.addLayout(row)


class SettingsPanel(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet(f"background: {_BG};")
        self._fields: dict[tuple[str, str], QLineEdit | QCheckBox | QDoubleSpinBox | QSpinBox] = {}
        self._cfg = configparser.ConfigParser()
        self._cfg.read(_CONFIG_PATH, encoding="utf-8")
        self._setup_ui()
        self._load_values()

    # ── UI build ───────────────────────────────────────────────────────────

    def _setup_ui(self):
        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea { border: none; background: transparent; }")

        container = QWidget()
        container.setStyleSheet("background: transparent;")
        inner = QVBoxLayout(container)
        inner.setContentsMargins(0, 0, 12, 0)
        inner.setSpacing(14)

        # ── API Keys ──────────────────────────────────────────────────────
        api_frame = _SectionFrame("[ API KEYS ]")
        for label, section, key, placeholder in [
            ("HIBP API Key", "API_KEYS", "HIBP_API_KEY", "your-hibp-key"),
            ("Twitter Bearer Token", "TWITTER_API", "BEARER_TOKEN", "AAAA..."),
            ("Twitter API Key", "TWITTER_API", "API_KEY", ""),
            ("Twitter API Secret", "TWITTER_API", "API_SECRET", ""),
            ("Reddit Client ID", "REDDIT_API", "CLIENT_ID", ""),
            ("Reddit Client Secret", "REDDIT_API", "CLIENT_SECRET", ""),
            ("GitHub Token", "GITHUB_API", "TOKEN", "ghp_..."),
            ("Bing API Key", "API_KEYS", "BING_API_KEY", ""),
            ("Shodan API Key", "API_KEYS", "SHODAN_API_KEY", ""),
            ("IntelX API Key", "API_KEYS", "INTELX_API_KEY", ""),
            ("ipinfo.io Token", "API_KEYS", "IPINFO_TOKEN", "(optional)"),
            ("EmailRep API Key", "API_KEYS", "EMAILREP_API_KEY", "(free at emailrep.io)"),
            (
                "Numverify API Key",
                "API_KEYS",
                "NUMVERIFY_API_KEY",
                "free at numverify.com — carrier/location",
            ),
            (
                "IPQS API Key",
                "API_KEYS",
                "IPQS_API_KEY",
                "free at ipqualityscore.com — fraud/VoIP/HLR",
            ),
            (
                "AbuseIPDB API Key",
                "API_KEYS",
                "ABUSEIPDB_API_KEY",
                "free at abuseipdb.com — 1000 req/day",
            ),
            (
                "Brave Search API Key",
                "API_KEYS",
                "BRAVE_API_KEY",
                "free at brave.com/search/api/ — optional, improves reliability",
            ),
            ("Instagram Username", "INSTAGRAM_API", "USERNAME", "your_insta_username"),
            (
                "LinkedIn Cookie (li_at)",
                "LINKEDIN_API",
                "SESSION_COOKIE",
                "Paste li_at cookie value from browser DevTools",
            ),
        ]:
            w = QLineEdit()
            w.setPlaceholderText(placeholder)
            w.setStyleSheet(_INPUT_CSS)
            w.setEchoMode(QLineEdit.EchoMode.Password)
            api_frame.add_row(label, w)
            self._fields[(section, key)] = w
        inner.addWidget(api_frame)

        # ── Image Recon ───────────────────────────────────────────────────
        img_frame = _SectionFrame("[ IMAGE RECON ]")
        for label, section, key, placeholder, masked in [
            ("SerpApi Key", "IMAGE_RECON", "SERPAPI_API_KEY", "Get free key at serpapi.com", True),
            (
                "Google Vision Creds",
                "IMAGE_RECON",
                "GOOGLE_VISION_CREDENTIALS_PATH",
                "Full path to GCP service-account JSON file",
                False,
            ),
            (
                "TinEye API Key",
                "IMAGE_RECON",
                "TINEYE_API_KEY",
                "Optional — leave blank for browser-open fallback",
                True,
            ),
        ]:
            w = QLineEdit()
            w.setPlaceholderText(placeholder)
            w.setStyleSheet(_INPUT_CSS)
            if masked:
                w.setEchoMode(QLineEdit.EchoMode.Password)
            img_frame.add_row(label, w)
            self._fields[(section, key)] = w

        face_cb = QCheckBox("Enable Face Analysis  (requires: pip install deepface)")
        face_cb.setStyleSheet(_CHECK_CSS)
        img_frame.add_row("", face_cb)
        self._fields[("IMAGE_RECON", "ENABLE_FACE_ANALYSIS")] = face_cb

        # ── Image Recon local analysis engines (default ON — no heavy deps) ──
        for _cb_label, _cb_key in [
            ("Enable ELA (Error Level Analysis)", "ENABLE_ELA"),
            ("Enable OCR text extraction  (pytesseract / easyocr)", "ENABLE_OCR"),
            ("Enable AI-generated image detection", "ENABLE_AI_DETECTION"),
            ("Enable Steganography detection", "ENABLE_STEGANO"),
            ("Enable Geolocation  (EXIF GPS + GeoCLIP visual)", "ENABLE_GEO"),
            ("Enable Face Match  (ArcFace — requires reference image)", "ENABLE_FACE_MATCH"),
        ]:
            _cb = QCheckBox(_cb_label)
            _cb.setStyleSheet(_CHECK_CSS)
            img_frame.add_row("", _cb)
            self._fields[("IMAGE_RECON", _cb_key)] = _cb

        inner.addWidget(img_frame)

        # ── Scan Settings ─────────────────────────────────────────────────
        scan_frame = _SectionFrame("[ SCAN SETTINGS ]")

        rate_spin = QDoubleSpinBox()
        rate_spin.setRange(0.0, 10.0)
        rate_spin.setSingleStep(0.1)
        rate_spin.setSuffix(" s")
        rate_spin.wheelEvent = lambda e: e.ignore()
        rate_spin.setStyleSheet(
            f"QDoubleSpinBox {{ background: {_PANEL}; color: {_MAIN}; "
            f"border-top: 3px solid #8A8580; border-left: 3px solid #929088; "
            f"border-bottom: 3px solid #FFFFFF; border-right: 3px solid #F8F8F6; "
            f"border-radius: 5px; font-family: Consolas; font-weight: 900; padding: 4px 8px; }}"
        )
        scan_frame.add_row("Rate Limit Delay", rate_spin)
        self._fields[("SETTINGS", "SCAN_RATE_LIMIT_DELAY")] = rate_spin

        timeout_spin = QSpinBox()
        timeout_spin.setRange(5, 120)
        timeout_spin.setSuffix(" s")
        timeout_spin.wheelEvent = lambda e: e.ignore()
        timeout_spin.setStyleSheet(
            f"QSpinBox {{ background: {_PANEL}; color: {_MAIN}; "
            f"border-top: 3px solid #8A8580; border-left: 3px solid #929088; "
            f"border-bottom: 3px solid #FFFFFF; border-right: 3px solid #F8F8F6; "
            f"border-radius: 5px; font-family: Consolas; font-weight: 900; padding: 4px 8px; }}"
        )
        scan_frame.add_row("Request Timeout", timeout_spin)
        self._fields[("SETTINGS", "REQUEST_TIMEOUT")] = timeout_spin

        inner.addWidget(scan_frame)

        # ── Feature Flags ─────────────────────────────────────────────────
        feat_frame = _SectionFrame("[ FEATURE FLAGS ]")
        for label, key in [
            ("Twitter Scraper", "ENABLE_TWITTER"),
            ("Reddit Scraper", "ENABLE_REDDIT"),
            ("GitHub Scraper", "ENABLE_GITHUB"),
            ("Instagram Scraper", "ENABLE_INSTAGRAM"),
            ("Snapchat Scraper", "ENABLE_SNAPCHAT"),
            ("Telegram Checker", "ENABLE_TELEGRAM"),
            ("Discord Checker", "ENABLE_DISCORD"),
            ("Twitch Scraper", "ENABLE_TWITCH"),
            ("LinkedIn Scraper", "ENABLE_LINKEDIN"),
            ("Pinterest Scraper", "ENABLE_PINTEREST"),
            ("Sherlock", "ENABLE_SHERLOCK"),
            ("Email Lookup", "ENABLE_EMAIL_LOOKUP"),
            ("Phone Lookup", "ENABLE_PHONE_LOOKUP"),
            ("Pastebin Scanner", "ENABLE_PASTEBIN_SCAN"),
            ("IP Profiler", "ENABLE_IP_PROFILER"),
            ("Domain Profiler", "ENABLE_DOMAIN_PROFILER"),
            ("Dark Web Scan", "ENABLE_DARK_WEB"),
        ]:
            cb = QCheckBox(label)
            cb.setStyleSheet(_CHECK_CSS)
            feat_frame.add_row("", cb)
            self._fields[("SETTINGS", key)] = cb
        inner.addWidget(feat_frame)

        # ── Tor Settings ──────────────────────────────────────────────────
        tor_frame = _SectionFrame("[ TOR PROXY ]")
        for label, section, key, placeholder in [
            ("Tor Proxy Host", "SETTINGS", "TOR_PROXY_HOST", "127.0.0.1"),
            ("Tor Proxy Port", "SETTINGS", "TOR_PROXY_PORT", "9150"),
        ]:
            w = QLineEdit()
            w.setPlaceholderText(placeholder)
            w.setStyleSheet(_INPUT_CSS)
            tor_frame.add_row(label, w)
            self._fields[(section, key)] = w
        inner.addWidget(tor_frame)

        inner.addStretch()
        scroll.setWidget(container)

        # ── Button bar ────────────────────────────────────────────────────
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(10)
        root.addWidget(scroll, stretch=1)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(10)

        save_btn = QPushButton("💾 Save Settings")
        save_btn.setStyleSheet(_BTN_SAVE)
        save_btn.clicked.connect(self._save)
        btn_row.addWidget(save_btn)

        show_btn = QPushButton("👁 Show / Hide Keys")
        show_btn.setStyleSheet(_BTN_SEC)
        show_btn.clicked.connect(self._toggle_echo)
        btn_row.addWidget(show_btn)

        btn_row.addStretch()
        root.addLayout(btn_row)

        self._show_keys = False

    # ── Load / Save ────────────────────────────────────────────────────────

    def _load_values(self):
        for (section, key), widget in self._fields.items():
            raw = ""
            found = self._cfg.has_section(section) and self._cfg.has_option(section, key)
            if found:
                raw = self._cfg.get(section, key).strip()

            if isinstance(widget, QCheckBox):
                # Feature flags default to True when not yet in config.ini.
                # Exception: IMAGE_RECON heavyweight dep flags default to False.
                _HEAVY_IMAGE_FLAGS = {"ENABLE_FACE_ANALYSIS", "ENABLE_FACE_MATCH"}
                if not found and key.startswith("ENABLE_"):
                    if section == "IMAGE_RECON" and key in _HEAVY_IMAGE_FLAGS:
                        widget.setChecked(False)  # heavyweight — off by default
                    else:
                        widget.setChecked(True)  # everything else defaults on
                else:
                    widget.setChecked(raw.lower() in ("true", "1", "yes"))
            elif isinstance(widget, QDoubleSpinBox):
                try:
                    widget.setValue(float(raw))
                except ValueError:
                    widget.setValue(0.5)
            elif isinstance(widget, QSpinBox):
                try:
                    widget.setValue(int(raw))
                except ValueError:
                    widget.setValue(30)
            else:
                widget.setText(raw)

    def _save(self):
        for (section, key), widget in self._fields.items():
            if not self._cfg.has_section(section):
                self._cfg.add_section(section)

            if isinstance(widget, QCheckBox):
                value = "true" if widget.isChecked() else "false"
            elif isinstance(widget, (QDoubleSpinBox, QSpinBox)):
                value = str(widget.value())
            else:
                value = widget.text().strip()

            self._cfg.set(section, key, value)

        try:
            with open(_CONFIG_PATH, "w", encoding="utf-8") as f:
                self._cfg.write(f)
            # Hot reload — apply changes immediately without restart
            try:
                from config.settings import reload_settings

                reload_settings()
            except Exception:
                pass
            # Reinit all modules that cache API keys at import time
            for _mod_path in [
                "modules.breach_aggregator",
                "modules.pastebin_scanner",
                "modules.ip_profiler",
                "modules.reddit_scraper",
                "modules.github_scraper",
                "modules.phone_profiler",
                "modules.linkedin_scraper",
                "modules.dark_web_checker",
                "modules.email_profiler",
                "modules.reverse_image.google_lens_module",
                "modules.reverse_image.google_vision_module",
                "modules.reverse_image.tineye_module",
                "modules.reverse_image.face_analysis_module",
                "modules.reverse_image.yandex_reverse",
                "utils.web_search",
            ]:
                try:
                    import importlib

                    _mod = importlib.import_module(_mod_path)
                    if hasattr(_mod, "reinit"):
                        _mod.reinit()
                except Exception:
                    pass
            QMessageBox.information(self, "Saved", "Settings saved and applied.")
        except Exception as e:
            QMessageBox.critical(self, "Save Error", str(e))

    def _toggle_echo(self):
        self._show_keys = not self._show_keys
        mode = QLineEdit.EchoMode.Normal if self._show_keys else QLineEdit.EchoMode.Password
        for (_, key), widget in self._fields.items():
            if isinstance(widget, QLineEdit) and (
                "KEY" in key or "TOKEN" in key or "SECRET" in key or "COOKIE" in key
            ):
                widget.setEchoMode(mode)
