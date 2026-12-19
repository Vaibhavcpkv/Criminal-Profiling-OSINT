"""
OSINT Profiler - Criminal Profiling Using OSINT
Main entry point for the application
"""

import os
import sys

# ── Frozen (.exe) mode: anchor CWD to the .exe's directory ──────────────────
# When running as a PyInstaller .exe, the CWD may be set to the shortcut's
# "Start in" folder, not the .exe's location.  This ensures logs/, data/,
# reports/, and config.ini are always created next to the .exe.
if getattr(sys, "frozen", False):
    os.chdir(os.path.dirname(sys.executable))

# ── Prevent random QtWebEngine blinking on Windows 11 hybrid-GPU systems ─────
# Chromium's DirectComposition overlay inside PyQt6 QWebEngineView causes
# periodic random flashes when animating canvas/CSS on Windows 11 laptops.
if sys.platform == "win32":
    _existing_flags = os.environ.get("QTWEBENGINE_CHROMIUM_FLAGS", "")
    if "--disable-direct-composition" not in _existing_flags:
        os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = (
            _existing_flags + " --disable-direct-composition"
        ).strip()


# ── Dependency check — runs before ANY other import ──────────────────────────
def _check_dependencies():
    """
    Verify all required packages are installed in the current Python/venv.
    If any are missing, print a clear one-line fix command and exit immediately
    instead of letting the app crash deep inside a module with a cryptic error.
    """
    _REQUIRED = [
        # package_to_import    pip_package_name
        ("PyQt6", "PyQt6>=6.7.0"),
        ("sqlalchemy", "SQLAlchemy==2.0.36"),
        ("reportlab", "reportlab"),
        ("matplotlib", "matplotlib>=3.9.0"),
        ("numpy", "numpy"),
        ("requests", "requests"),
        ("PIL", "pillow"),
        ("praw", "praw"),
        ("bs4", "beautifulsoup4"),
        ("instaloader", "instaloader"),
        ("selenium", "selenium"),
        ("argon2", "argon2-cffi>=23.1.0"),
        ("pyotp", "pyotp>=2.9.0"),
        ("qrcode", "qrcode[pil]>=7.4.2"),
    ]
    missing = []
    for import_name, pip_name in _REQUIRED:
        try:
            __import__(import_name)
        except ImportError:
            missing.append(pip_name)

    if missing:
        print("\n" + "=" * 70)
        print("[X] MISSING DEPENDENCIES — app cannot start")
        print("=" * 70)
        print("    The following packages are not installed in this Python:\n")
        for pkg in missing:
            print(f"      • {pkg}")
        print(f"\n    Current Python: {sys.executable}")
        print("\n    Run this command to fix it:\n")
        print(f"      {sys.executable} -m pip install -r requirements.txt")
        print("=" * 70 + "\n")
        sys.exit(1)


if not getattr(sys, "frozen", False):
    _check_dependencies()
# ─────────────────────────────────────────────────────────────────────────────

from PyQt6.QtWidgets import QApplication

from app.db import init_db
from ui.main_window import MainWindow
from ui.web_dashboard import WebDashboardWindow


def print_banner():
    """Print startup banner to console"""
    print("\n" + "=" * 70)
    print("[*] OSINT PROFILER - Criminal Profiling Using OSINT")
    print("=" * 70)


def print_config_status():
    """Print API configuration status to console"""
    from config.settings import (
        CONFIG_LOADED,
        GITHUB_TOKEN,
        HIBP_API_KEY,
        REDDIT_CLIENT_ID,
        TWITTER_BEARER_TOKEN,
        VERSION,
    )

    print(f"\n[*] Version: {VERSION}")

    if CONFIG_LOADED:
        print("[+] Configuration loaded from config.ini")
    else:
        print("[!] config.ini not found - using defaults")

    print("\n[*] API Configuration Status:")

    if REDDIT_CLIENT_ID and REDDIT_CLIENT_ID != "YOUR_CLIENT_ID_HERE":
        print("  [+] Reddit API: Configured")
    else:
        print("  [-] Reddit API: Not configured")

    if TWITTER_BEARER_TOKEN and TWITTER_BEARER_TOKEN != "YOUR_TOKEN_HERE":
        print("  [+] Twitter API: Configured")
    else:
        print("  [-] Twitter API: Not configured (Selenium scraper will be used)")

    if GITHUB_TOKEN and GITHUB_TOKEN != "YOUR_TOKEN_HERE":
        print("  [+] GitHub API: Configured")
    else:
        print("  [-] GitHub API: Not configured (Public API will be used)")

    if HIBP_API_KEY and HIBP_API_KEY != "YOUR_HIBP_KEY_HERE":
        print("  [+] HIBP API: Configured")
    else:
        print("  [-] HIBP API: Not configured (Breach checks disabled)")

    print("\n[*] App works without API keys, but with limited functionality")
    print("    Add API keys to config.ini for full features")
    print("=" * 70 + "\n")


def main():
    """Main application entry point"""

    # Print startup information to console
    print_banner()
    print_config_status()

    # Initialize database
    print("[*] Initializing database...")
    init_db()
    print("[+] Database initialized\n")

    # Initialize logging
    try:
        from utils.logger import logger

        logger.info("=" * 50)
        logger.info("OSINT Profiler Application Starting")
        logger.info("=" * 50)
    except Exception as e:
        print(f"[!] Logging initialization failed: {e}")

    # Create Qt application
    print("[*] Starting GUI application...")
    # QtWebEngineWidgets must be imported BEFORE QApplication is constructed.
    # This registers WebEngine with Qt's platform plugin during QApplication
    # init so the GL surface is ready from the start — no HWND recreation when
    # Graph/Timeline is first opened (avoids the reload flash + black titlebar).
    try:
        import PyQt6.QtWebEngineWidgets as _qwew  # noqa: F401

        del _qwew
    except Exception:
        pass
    app = QApplication(sys.argv)
    app.setApplicationName("OSINT Profiler")
    app.setOrganizationName("OSINT Research")

    # ── Launch UI (Default: Integrated Dynamic Web Suite with Animated Web Login) ──
    use_classic = "--classic-ui" in sys.argv
    _main_ref = [None]

    if not use_classic:
        win = WebDashboardWindow()
        _main_ref[0] = win
        win.show()
        print("[+] Dynamic Web Intelligence Suite launched (Web Auth Portal active)!\n")
        print("=" * 70 + "\n")
        sys.exit(app.exec())

    # ── Classic PyQt6 fallback (--classic-ui) ────────────────────────────
    from app.auth import clear_session, has_any_users
    from ui.login_window import LoginWindow

    if not has_any_users():
        print("[*] No users found — launching first-time setup wizard...")
        from ui.setup_wizard import SetupWizard

        wizard = SetupWizard()
        if wizard.exec() != SetupWizard.DialogCode.Accepted:
            print("[!] Setup wizard cancelled — exiting.")
            sys.exit(0)
        print("[+] Admin account created.")

    login_win = LoginWindow()

    def _show_main():
        win = MainWindow()
        win.logout_confirmed.connect(lambda: _show_login(win))
        _main_ref[0] = win
        login_win.hide()
        win.show()

    def _show_login(main_win):
        _main_ref[0] = None
        main_win.close()
        clear_session()
        login_win.clear_password()
        login_win.show()

    login_win.login_success.connect(_show_main)
    login_win.show()
    print("[*] Classic login window shown — waiting for authentication...")

    sys.exit(app.exec())


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[!] Application interrupted by user (Ctrl+C)")
        sys.exit(0)
    except Exception as e:
        print(f"\n\n[X] Fatal error: {e}")
        import traceback

        traceback.print_exc()
        sys.exit(1)
