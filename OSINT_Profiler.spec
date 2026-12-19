# -*- mode: python ; coding: utf-8 -*-
"""
OSINT Profiler — PyInstaller spec file
Builds a single-folder distribution (--onedir).

Usage:
    cd D:\project\OSINT_Profiler
    .venv\Scripts\pyinstaller OSINT_Profiler.spec

Output:  dist\OSINT_Profiler\OSINT_Profiler.exe
"""

import os, sys
from PyInstaller.utils.hooks import collect_all, collect_submodules, collect_data_files

# ── Project root ────────────────────────────────────────────────────────────
PROJ = os.path.abspath(".")

# ── Hidden imports ──────────────────────────────────────────────────────────
# All modules loaded dynamically (importlib, try/except, inside functions).

_project_hidden = [
    # app layer
    "app.auth",
    "app.models",
    "app.db",
    "app.save",

    # config
    "config.settings",

    # core
    "core.worker",

    # utils
    "utils.logger",
    "utils.validators",
    "utils.web_search",
    "utils.dark_web_utils",

    # UI
    "ui.main_window",
    "ui.web_dashboard",
    "ui.login_window",
    "ui.setup_wizard",
    "ui.forgot_password_dialog",
    "ui.account_dialog",
    "ui.user_management_panel",
    "ui.log_viewer_panel",
    "ui.settings_panel",
    "ui.image_recon_page",
    "ui.intel_brief_page",
    "ui.database_viewer",
    "ui.profile_comparison_dialog",
    "ui.batch_input_dialog",
    "ui.widgets.cyber_card",

    # OSINT modules
    "modules.api_health",
    "modules.breach_aggregator",
    "modules.dark_web_checker",
    "modules.discord_checker",
    "modules.domain_profiler",
    "modules.email_profiler",
    "modules.entity_extractor",
    "modules.extended_osint",
    "modules.github_scraper",
    "modules.graph_generator",
    "modules.instagram_scraper",
    "modules.intelligence_summarizer",
    "modules.ip_profiler",
    "modules.json_exporter",
    "modules.linkedin_scraper",
    "modules.pastebin_scanner",
    "modules.pdf_report",
    "modules.phone_profiler",
    "modules.pinterest_scraper",
    "modules.reddit_scraper",
    "modules.search_history",
    "modules.snapchat_scraper",
    "modules.telegram_checker",
    "modules.timeline_generator",
    "modules.correlation_engine",
    "modules.twitch_scraper",
    "modules.twitter_scraper",
    "modules.url_analyzer",

    # Image recon sub-modules
    "modules.reverse_image",
    "modules.reverse_image.exif_extractor",
    "modules.reverse_image.google_lens_module",
    "modules.reverse_image.google_vision_module",
    "modules.reverse_image.tineye_module",
    "modules.reverse_image.yandex_reverse",
    "modules.reverse_image.face_analysis_module",
    "modules.reverse_image.browser_links",
    "modules.reverse_image.ela_module",
    "modules.reverse_image.ocr_module",
    "modules.reverse_image.stegano_module",
    "modules.reverse_image.geo_module",
    "modules.reverse_image.geo_worker",
    "modules.reverse_image.ai_detection_module",
    "modules.reverse_image.face_analysis_worker",
    "modules.reverse_image.face_match_worker",

    # Sherlock
    "modules.sherlock",
    "modules.sherlock.sherlock_service",
]

_thirdparty_hidden = [
    # Auth
    "argon2",
    "argon2.low_level",
    "argon2._ffi",
    "pyotp",
    "qrcode",
    "qrcode.image.pil",

    # Database
    "sqlalchemy",
    "sqlalchemy.dialects.sqlite",

    # Web / HTTP
    "requests",
    "httpx",
    "trio",
    "urllib3",

    # Scraping / Automation
    "instaloader",
    "selenium",
    "selenium.webdriver",
    "selenium.webdriver.common.by",
    "selenium.webdriver.support.ui",
    "selenium.webdriver.support.expected_conditions",
    "selenium.common.exceptions",
    "undetected_chromedriver",
    "bs4",
    "praw",

    # DNS / WHOIS
    "dns",
    "dns.resolver",
    "whois",

    # Phone
    "phonenumbers",

    # Email
    "holehe",
    "holehe.core",

    # Image / Vision
    "PIL",
    "PIL.Image",
    "PIL.ExifTags",
    "exifread",
    "piexif",
    "imagehash",
    "stegano",

    # ML / AI (heavy — included for full functionality)
    "torch",
    "numpy",
    "easyocr",
    "pytesseract",

    # Reporting / Visualization
    "reportlab",
    "reportlab.lib",
    "reportlab.platypus",
    "matplotlib",
    "matplotlib.backends.backend_agg",
    "plotly",
    "pyvis",

    # GUI
    "PyQt6",
    "PyQt6.QtWidgets",
    "PyQt6.QtCore",
    "PyQt6.QtGui",
    "PyQt6.QtWebEngineWidgets",
    "PyQt6.QtWebEngineCore",
    "PyQt6.QtWebChannel",
    "qtawesome",

    # Misc
    "configparser",
]

hiddenimports = _project_hidden + _thirdparty_hidden

# ── Data files ──────────────────────────────────────────────────────────────
# Non-Python files the app reads at runtime.

datas = [
    # D3.js visualization library (used by graph_generator.py)
    (os.path.join(PROJ, "modules", "d3.v7.min.js"), "modules"),
    # Cyber Web Dashboard assets (HTML / CSS / JS)
    (os.path.join(PROJ, "ui", "web"), os.path.join("ui", "web")),
]

# Collect qtawesome icon font data files & full sherlock_project package (for frozen .exe)
datas += collect_data_files("qtawesome")
binaries = []
try:
    _sp_datas, _sp_bins, _sp_hidden = collect_all("sherlock_project")
    datas += _sp_datas
    binaries += _sp_bins
    hiddenimports += _sp_hidden
except Exception:
    pass

# ── Analysis ────────────────────────────────────────────────────────────────

a = Analysis(
    [os.path.join(PROJ, "main.py")],
    pathex=[PROJ],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        # Exclude heavy unused packages to reduce size (uncomment if needed)
        # "deepface",
        # "tf_keras",
        # "tensorflow",
        # "geoclip",
        # "torch",
    ],
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,   # onedir mode
    name="OSINT_Profiler",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,           # Clean GUI-only Windows desktop app
    icon=None,               # Add .ico path here for custom icon
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="OSINT_Profiler",
)
