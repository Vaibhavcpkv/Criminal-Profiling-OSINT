"""
Instagram Session Manager
Logs in to Instagram, saves session file, and updates config.ini automatically.

Usage:
    python scripts/instagram_login.py
    python scripts/instagram_login.py --username your_username
"""

import configparser
import getpass
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_PATH = BASE_DIR / "config.ini"


def login(username: str = None):
    try:
        import instaloader
    except ImportError:
        print("[!] instaloader not installed. Run: pip install instaloader")
        sys.exit(1)

    # Get credentials
    if not username:
        username = input("Instagram username: ").strip()
    if not username:
        print("[!] Username cannot be empty.")
        sys.exit(1)

    password = getpass.getpass("Instagram password: ")
    if not password:
        print("[!] Password cannot be empty.")
        sys.exit(1)

    # Login
    L = instaloader.Instaloader(quiet=True)
    print(f"[*] Logging in as @{username}...")
    try:
        L.login(username, password)
    except instaloader.exceptions.BadCredentialsException:
        print("[!] Wrong username or password.")
        sys.exit(1)
    except instaloader.exceptions.TwoFactorAuthRequiredException:
        code = input("Enter 2FA code: ").strip()
        try:
            L.two_factor_login(code)
        except Exception as e:
            print(f"[!] 2FA failed: {e}")
            sys.exit(1)
    except Exception as e:
        print(f"[!] Login failed: {e}")
        sys.exit(1)

    # Save session
    L.save_session_to_file()
    print(f"[+] Session saved for @{username}")

    # Update config.ini
    config = configparser.ConfigParser()
    if CONFIG_PATH.exists():
        config.read(CONFIG_PATH, encoding="utf-8")

    if not config.has_section("INSTAGRAM_API"):
        config.add_section("INSTAGRAM_API")

    config.set("INSTAGRAM_API", "USERNAME", username)

    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        config.write(f)

    print(f"[+] config.ini updated: USERNAME = {username}")
    print("\n[+] Done! Instagram module is ready to use.")


if __name__ == "__main__":
    user = None
    if len(sys.argv) > 2 and sys.argv[1] == "--username":
        user = sys.argv[2]
    login(user)
