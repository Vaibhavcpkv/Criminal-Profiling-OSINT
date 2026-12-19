"""
Configuration Settings — v2.0
Centralised config for OSINT Profiler. Reads config.ini first, falls back to env vars.
"""

import configparser
import os

# ── Paths ─────────────────────────────────────────────────────────────────────
# In frozen (.exe) mode, use the .exe's directory for user data (config, db,
# logs, reports).  In dev mode, use the project root as before.
import sys as _sys
import threading
from pathlib import Path

if getattr(_sys, "frozen", False):
    BASE_DIR = Path(_sys.executable).resolve().parent
else:
    BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_PATH = BASE_DIR / "data" / "osint.db"
DATABASE_URL = f"sqlite:///{DATABASE_PATH}"

# ── Load config.ini ───────────────────────────────────────────────────────────
config = configparser.ConfigParser()
config_file = BASE_DIR / "config.ini"


def _resolve_vision_credentials(configured_path: str) -> str:
    """Resolve Google Vision JSON key path, auto-detecting osint-vision-*.json in BASE_DIR."""
    val = (configured_path or "").strip()
    if val:
        p = Path(val)
        if not p.is_absolute():
            candidate = BASE_DIR / p
            if candidate.exists():
                return str(candidate)
        if p.exists():
            return str(p)
        return val
    matches = sorted(BASE_DIR.glob("osint-vision-*.json"))
    if matches:
        return str(matches[0])
    return ""


# ── Default values (overridden below) ─────────────────────────────────────────
TWITTER_BEARER_TOKEN = ""
TWITTER_API_KEY = ""
TWITTER_API_SECRET = ""
TWITTER_ACCESS_TOKEN = ""
TWITTER_ACCESS_SECRET = ""

REDDIT_CLIENT_ID = ""
REDDIT_CLIENT_SECRET = ""
REDDIT_USER_AGENT = "OSINT-Profiler/2.0"

GITHUB_TOKEN = ""
HIBP_API_KEY = ""
BING_API_KEY = ""
LINKEDIN_SESSION_COOKIE = ""  # li_at cookie — bypasses LinkedIn authwall

# New v2.0 API keys
SHODAN_API_KEY = ""
INTELX_API_KEY = ""
IPINFO_TOKEN = ""  # ipinfo.io — free tier works without token
EMAILREP_API_KEY = ""  # emailrep.io — free key available at emailrep.io
NUMVERIFY_API_KEY = ""  # numverify.com — free tier: 100 req/month, carrier + location enrichment
IPQS_API_KEY = ""  # ipqualityscore.com — free tier: ~200 req/month, fraud score + VoIP + HLR
ABUSEIPDB_API_KEY = ""  # abuseipdb.com — free tier: 1000 req/day, IP abuse reputation
BRAVE_API_KEY = ""  # brave.com/search/api/ — free tier: 2000 queries/month, structured JSON

DEBUG = False
MAX_RETRIES = 3
REQUEST_TIMEOUT = 30
SCAN_RATE_LIMIT_DELAY = 0.1  # seconds between module calls

# ── Image Recon API keys (v2.1) ───────────────────────────────────────────────
SERPAPI_API_KEY = ""  # SerpApi — Google Lens reverse image search
GOOGLE_VISION_CREDENTIALS_PATH = ""  # Path to GCP service-account JSON key file
TINEYE_API_KEY = ""  # TinEye MatchEngine API key (paid)
ENABLE_FACE_ANALYSIS = False  # DeepFace — requires: pip install deepface

# Image Recon v2.2 — local analysis engines (no API key required)
ENABLE_ELA = True  # Error Level Analysis — Pillow only
ENABLE_OCR = True  # Text extraction — pytesseract or easyocr
ENABLE_AI_DETECTION = True  # AI-generated image heuristics — Pillow + optional numpy
ENABLE_STEGANO = True  # Steganography detection — Pillow only
ENABLE_GEO = True  # Geolocation — EXIF GPS + GeoCLIP visual (pip install geoclip)
ENABLE_FACE_MATCH = False  # DeepFace ArcFace face matching — requires reference image

CONFIG_LOADED = False

_PLACEHOLDERS = {"your_", "your-", "xxx", "aaa", "ghp_...", "enter_", "put_"}


def _get(section, key, fallback=""):
    """Read a config value, returning empty string for placeholder/missing values."""
    val = config.get(section, key, fallback=fallback) if config.has_section(section) else fallback
    val = val.strip()
    if any(val.lower().startswith(p) for p in _PLACEHOLDERS) or val.upper().endswith("_HERE"):
        return ""
    return val


if config_file.exists():
    try:
        config.read(config_file, encoding="utf-8")

        HIBP_API_KEY = _get("API_KEYS", "HIBP_API_KEY")
        BING_API_KEY = _get("API_KEYS", "BING_API_KEY")
        SHODAN_API_KEY = _get("API_KEYS", "SHODAN_API_KEY")
        INTELX_API_KEY = _get("API_KEYS", "INTELX_API_KEY")
        IPINFO_TOKEN = _get("API_KEYS", "IPINFO_TOKEN")
        EMAILREP_API_KEY = _get("API_KEYS", "EMAILREP_API_KEY")
        NUMVERIFY_API_KEY = _get("API_KEYS", "NUMVERIFY_API_KEY")
        IPQS_API_KEY = _get("API_KEYS", "IPQS_API_KEY")
        ABUSEIPDB_API_KEY = _get("API_KEYS", "ABUSEIPDB_API_KEY")
        BRAVE_API_KEY = _get("API_KEYS", "BRAVE_API_KEY")

        TWITTER_BEARER_TOKEN = _get("TWITTER_API", "BEARER_TOKEN")
        TWITTER_API_KEY = _get("TWITTER_API", "API_KEY")
        TWITTER_API_SECRET = _get("TWITTER_API", "API_SECRET")
        TWITTER_ACCESS_TOKEN = _get("TWITTER_API", "ACCESS_TOKEN")
        TWITTER_ACCESS_SECRET = _get("TWITTER_API", "ACCESS_SECRET")

        REDDIT_CLIENT_ID = _get("REDDIT_API", "CLIENT_ID")
        REDDIT_CLIENT_SECRET = _get("REDDIT_API", "CLIENT_SECRET")
        REDDIT_USER_AGENT = _get("REDDIT_API", "USER_AGENT", "OSINT-Profiler/2.0")

        GITHUB_TOKEN = _get("GITHUB_API", "TOKEN")
        LINKEDIN_SESSION_COOKIE = _get("LINKEDIN_API", "SESSION_COOKIE")

        # Image Recon keys
        SERPAPI_API_KEY = _get("IMAGE_RECON", "SERPAPI_API_KEY")
        GOOGLE_VISION_CREDENTIALS_PATH = _resolve_vision_credentials(
            _get("IMAGE_RECON", "GOOGLE_VISION_CREDENTIALS_PATH")
        )
        TINEYE_API_KEY = _get("IMAGE_RECON", "TINEYE_API_KEY")
        if config.has_section("IMAGE_RECON"):

            def _img_flag_load(key, default=True):
                raw = config.get("IMAGE_RECON", key, fallback=str(default))
                return raw.strip().lower() in ("true", "1", "yes")

            fa_raw = config.get("IMAGE_RECON", "ENABLE_FACE_ANALYSIS", fallback="false")
            ENABLE_FACE_ANALYSIS = fa_raw.strip().lower() in ("true", "1", "yes")
            ENABLE_ELA = _img_flag_load("ENABLE_ELA", True)
            ENABLE_OCR = _img_flag_load("ENABLE_OCR", True)
            ENABLE_AI_DETECTION = _img_flag_load("ENABLE_AI_DETECTION", True)
            ENABLE_STEGANO = _img_flag_load("ENABLE_STEGANO", True)
            ENABLE_GEO = _img_flag_load("ENABLE_GEO", True)
            ENABLE_FACE_MATCH = _img_flag_load("ENABLE_FACE_MATCH", False)

        if config.has_section("SETTINGS"):
            DEBUG = config.get("SETTINGS", "DEBUG", fallback="False").lower() == "true"
            MAX_RETRIES = config.getint("SETTINGS", "MAX_RETRIES", fallback=3)
            REQUEST_TIMEOUT = config.getint("SETTINGS", "REQUEST_TIMEOUT", fallback=30)
            SCAN_RATE_LIMIT_DELAY = config.getfloat(
                "SETTINGS", "SCAN_RATE_LIMIT_DELAY", fallback=0.5
            )

        CONFIG_LOADED = True

    except Exception:
        CONFIG_LOADED = False

else:
    # Fallback: environment variables
    TWITTER_BEARER_TOKEN = os.getenv("TWITTER_BEARER_TOKEN", "")
    TWITTER_API_KEY = os.getenv("TWITTER_API_KEY", "")
    TWITTER_API_SECRET = os.getenv("TWITTER_API_SECRET", "")
    TWITTER_ACCESS_TOKEN = os.getenv("TWITTER_ACCESS_TOKEN", "")
    TWITTER_ACCESS_SECRET = os.getenv("TWITTER_ACCESS_SECRET", "")

    REDDIT_CLIENT_ID = os.getenv("REDDIT_CLIENT_ID", "")
    REDDIT_CLIENT_SECRET = os.getenv("REDDIT_CLIENT_SECRET", "")
    REDDIT_USER_AGENT = os.getenv("REDDIT_USER_AGENT", "OSINT-Profiler/2.0")

    GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")
    LINKEDIN_SESSION_COOKIE = os.getenv("LINKEDIN_SESSION_COOKIE", "")
    HIBP_API_KEY = os.getenv("HIBP_API_KEY", "")
    BING_API_KEY = os.getenv("BING_API_KEY", "")
    SHODAN_API_KEY = os.getenv("SHODAN_API_KEY", "")
    INTELX_API_KEY = os.getenv("INTELX_API_KEY", "")
    IPINFO_TOKEN = os.getenv("IPINFO_TOKEN", "")
    EMAILREP_API_KEY = os.getenv("EMAILREP_API_KEY", "")
    NUMVERIFY_API_KEY = os.getenv("NUMVERIFY_API_KEY", "")
    IPQS_API_KEY = os.getenv("IPQS_API_KEY", "")
    ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
    BRAVE_API_KEY = os.getenv("BRAVE_API_KEY", "")

    # Image Recon
    SERPAPI_API_KEY = os.getenv("SERPAPI_API_KEY", "")
    GOOGLE_VISION_CREDENTIALS_PATH = _resolve_vision_credentials(
        os.getenv("GOOGLE_VISION_CREDENTIALS_PATH", "")
    )
    TINEYE_API_KEY = os.getenv("TINEYE_API_KEY", "")
    ENABLE_FACE_ANALYSIS = os.getenv("ENABLE_FACE_ANALYSIS", "false").lower() in (
        "true",
        "1",
        "yes",
    )
    ENABLE_ELA = os.getenv("ENABLE_ELA", "true").lower() in ("true", "1", "yes")
    ENABLE_OCR = os.getenv("ENABLE_OCR", "true").lower() in ("true", "1", "yes")
    ENABLE_AI_DETECTION = os.getenv("ENABLE_AI_DETECTION", "true").lower() in ("true", "1", "yes")
    ENABLE_STEGANO = os.getenv("ENABLE_STEGANO", "true").lower() in ("true", "1", "yes")
    ENABLE_GEO = os.getenv("ENABLE_GEO", "true").lower() in ("true", "1", "yes")
    ENABLE_FACE_MATCH = os.getenv("ENABLE_FACE_MATCH", "false").lower() in ("true", "1", "yes")

    DEBUG = os.getenv("DEBUG", "False").lower() == "true"

# ── Output Directories ────────────────────────────────────────────────────────
REPORTS_DIR = BASE_DIR / "reports"
LOGS_DIR = BASE_DIR / "logs"
EXPORTS_DIR = BASE_DIR / "exports"
DATA_DIR = BASE_DIR / "data"

for _d in [REPORTS_DIR, LOGS_DIR, EXPORTS_DIR, DATA_DIR, EXPORTS_DIR / "sherlock"]:
    _d.mkdir(parents=True, exist_ok=True)

# ── Scraping / network ────────────────────────────────────────────────────────
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0.0.0 Safari/537.36"
)
RATE_LIMIT_DELAY = 1  # seconds between requests (general)

# ── Display limits ────────────────────────────────────────────────────────────
MAX_DARK_WEB_RESULTS = 20
MAX_SHERLOCK_RESULTS = 100


# ── Feature Flags ─────────────────────────────────────────────────────────────
def _flag(key, default=True):
    """Read a feature flag from config.ini [SETTINGS] section, default True."""
    if config.has_section("SETTINGS") and config.has_option("SETTINGS", key):
        return config.get("SETTINGS", key).strip().lower() in ("true", "1", "yes")
    return default


ENABLE_TWITTER = _flag("ENABLE_TWITTER")
ENABLE_REDDIT = _flag("ENABLE_REDDIT")
ENABLE_GITHUB = _flag("ENABLE_GITHUB")
ENABLE_DARK_WEB = _flag("ENABLE_DARK_WEB")
ENABLE_PHONE_LOOKUP = _flag("ENABLE_PHONE_LOOKUP")
ENABLE_EMAIL_LOOKUP = _flag("ENABLE_EMAIL_LOOKUP")
ENABLE_SHERLOCK = _flag("ENABLE_SHERLOCK")

# New v2.0 platform flags
ENABLE_INSTAGRAM = _flag("ENABLE_INSTAGRAM")
ENABLE_SNAPCHAT = _flag("ENABLE_SNAPCHAT")
ENABLE_TELEGRAM = _flag("ENABLE_TELEGRAM")
ENABLE_DISCORD = _flag("ENABLE_DISCORD")
ENABLE_TWITCH = _flag("ENABLE_TWITCH")
ENABLE_LINKEDIN = _flag("ENABLE_LINKEDIN")
ENABLE_PINTEREST = _flag("ENABLE_PINTEREST")
ENABLE_PASTEBIN_SCAN = _flag("ENABLE_PASTEBIN_SCAN")
ENABLE_IP_PROFILER = _flag("ENABLE_IP_PROFILER")
ENABLE_DOMAIN_PROFILER = _flag("ENABLE_DOMAIN_PROFILER")

# ── Tor / dark web ────────────────────────────────────────────────────────────
TOR_PROXY_HOST = "127.0.0.1"
TOR_PROXY_PORT = 9150

# ── Hot Reload ────────────────────────────────────────────────────────────────
_reload_lock = threading.RLock()  # prevents concurrent/partial reloads


def reload_settings():
    """Re-read config.ini and update all module-level variables in-place.
    Called by the settings panel after saving so changes take effect immediately.
    Thread-safe: _reload_lock prevents concurrent or partial reloads."""
    global config, CONFIG_LOADED
    global HIBP_API_KEY, BING_API_KEY, SHODAN_API_KEY, INTELX_API_KEY
    global \
        IPINFO_TOKEN, \
        EMAILREP_API_KEY, \
        NUMVERIFY_API_KEY, \
        IPQS_API_KEY, \
        ABUSEIPDB_API_KEY, \
        BRAVE_API_KEY
    global TWITTER_BEARER_TOKEN, TWITTER_API_KEY, TWITTER_API_SECRET
    global TWITTER_ACCESS_TOKEN, TWITTER_ACCESS_SECRET
    global REDDIT_CLIENT_ID, REDDIT_CLIENT_SECRET, REDDIT_USER_AGENT
    global GITHUB_TOKEN, LINKEDIN_SESSION_COOKIE
    global DEBUG, MAX_RETRIES, REQUEST_TIMEOUT, SCAN_RATE_LIMIT_DELAY
    global ENABLE_TWITTER, ENABLE_REDDIT, ENABLE_GITHUB, ENABLE_DARK_WEB
    global ENABLE_PHONE_LOOKUP, ENABLE_EMAIL_LOOKUP, ENABLE_SHERLOCK
    global ENABLE_INSTAGRAM, ENABLE_SNAPCHAT, ENABLE_TELEGRAM, ENABLE_DISCORD
    global ENABLE_TWITCH, ENABLE_LINKEDIN, ENABLE_PINTEREST
    global ENABLE_PASTEBIN_SCAN, ENABLE_IP_PROFILER, ENABLE_DOMAIN_PROFILER
    global TOR_PROXY_HOST, TOR_PROXY_PORT
    global SERPAPI_API_KEY, GOOGLE_VISION_CREDENTIALS_PATH, TINEYE_API_KEY, ENABLE_FACE_ANALYSIS
    global \
        ENABLE_ELA, \
        ENABLE_OCR, \
        ENABLE_AI_DETECTION, \
        ENABLE_STEGANO, \
        ENABLE_GEO, \
        ENABLE_FACE_MATCH

    with _reload_lock:
        config = configparser.ConfigParser()
        if config_file.exists():
            config.read(config_file, encoding="utf-8")

        # API keys
        HIBP_API_KEY = _get("API_KEYS", "HIBP_API_KEY")
        BING_API_KEY = _get("API_KEYS", "BING_API_KEY")
        SHODAN_API_KEY = _get("API_KEYS", "SHODAN_API_KEY")
        INTELX_API_KEY = _get("API_KEYS", "INTELX_API_KEY")
        IPINFO_TOKEN = _get("API_KEYS", "IPINFO_TOKEN")
        EMAILREP_API_KEY = _get("API_KEYS", "EMAILREP_API_KEY")
        NUMVERIFY_API_KEY = _get("API_KEYS", "NUMVERIFY_API_KEY")
        IPQS_API_KEY = _get("API_KEYS", "IPQS_API_KEY")
        ABUSEIPDB_API_KEY = _get("API_KEYS", "ABUSEIPDB_API_KEY")
        BRAVE_API_KEY = _get("API_KEYS", "BRAVE_API_KEY")

        TWITTER_BEARER_TOKEN = _get("TWITTER_API", "BEARER_TOKEN")
        TWITTER_API_KEY = _get("TWITTER_API", "API_KEY")
        TWITTER_API_SECRET = _get("TWITTER_API", "API_SECRET")
        TWITTER_ACCESS_TOKEN = _get("TWITTER_API", "ACCESS_TOKEN")
        TWITTER_ACCESS_SECRET = _get("TWITTER_API", "ACCESS_SECRET")

        REDDIT_CLIENT_ID = _get("REDDIT_API", "CLIENT_ID")
        REDDIT_CLIENT_SECRET = _get("REDDIT_API", "CLIENT_SECRET")
        REDDIT_USER_AGENT = _get("REDDIT_API", "USER_AGENT", "OSINT-Profiler/2.0")

        GITHUB_TOKEN = _get("GITHUB_API", "TOKEN")
        LINKEDIN_SESSION_COOKIE = _get("LINKEDIN_API", "SESSION_COOKIE")

        # Image Recon keys
        SERPAPI_API_KEY = _get("IMAGE_RECON", "SERPAPI_API_KEY")
        GOOGLE_VISION_CREDENTIALS_PATH = _resolve_vision_credentials(
            _get("IMAGE_RECON", "GOOGLE_VISION_CREDENTIALS_PATH")
        )
        TINEYE_API_KEY = _get("IMAGE_RECON", "TINEYE_API_KEY")
        if config.has_section("IMAGE_RECON"):

            def _img_flag_reload(key, default=True):
                raw = config.get("IMAGE_RECON", key, fallback=str(default))
                return raw.strip().lower() in ("true", "1", "yes")

            fa_raw = config.get("IMAGE_RECON", "ENABLE_FACE_ANALYSIS", fallback="false")
            ENABLE_FACE_ANALYSIS = fa_raw.strip().lower() in ("true", "1", "yes")
            ENABLE_ELA = _img_flag_reload("ENABLE_ELA", True)
            ENABLE_OCR = _img_flag_reload("ENABLE_OCR", True)
            ENABLE_AI_DETECTION = _img_flag_reload("ENABLE_AI_DETECTION", True)
            ENABLE_STEGANO = _img_flag_reload("ENABLE_STEGANO", True)
            ENABLE_GEO = _img_flag_reload("ENABLE_GEO", True)
            ENABLE_FACE_MATCH = _img_flag_reload("ENABLE_FACE_MATCH", False)

        # Scan settings
        if config.has_section("SETTINGS"):
            DEBUG = config.get("SETTINGS", "DEBUG", fallback="False").lower() == "true"
            try:
                MAX_RETRIES = config.getint("SETTINGS", "MAX_RETRIES", fallback=3)
            except ValueError:
                MAX_RETRIES = 3
            try:
                REQUEST_TIMEOUT = config.getint("SETTINGS", "REQUEST_TIMEOUT", fallback=30)
            except ValueError:
                REQUEST_TIMEOUT = 30
            try:
                SCAN_RATE_LIMIT_DELAY = config.getfloat(
                    "SETTINGS", "SCAN_RATE_LIMIT_DELAY", fallback=0.5
                )
            except ValueError:
                SCAN_RATE_LIMIT_DELAY = 0.5

        # Feature flags
        ENABLE_TWITTER = _flag("ENABLE_TWITTER")
        ENABLE_REDDIT = _flag("ENABLE_REDDIT")
        ENABLE_GITHUB = _flag("ENABLE_GITHUB")
        ENABLE_DARK_WEB = _flag("ENABLE_DARK_WEB")
        ENABLE_PHONE_LOOKUP = _flag("ENABLE_PHONE_LOOKUP")
        ENABLE_EMAIL_LOOKUP = _flag("ENABLE_EMAIL_LOOKUP")
        ENABLE_SHERLOCK = _flag("ENABLE_SHERLOCK")
        ENABLE_INSTAGRAM = _flag("ENABLE_INSTAGRAM")
        ENABLE_SNAPCHAT = _flag("ENABLE_SNAPCHAT")
        ENABLE_TELEGRAM = _flag("ENABLE_TELEGRAM")
        ENABLE_DISCORD = _flag("ENABLE_DISCORD")
        ENABLE_TWITCH = _flag("ENABLE_TWITCH")
        ENABLE_LINKEDIN = _flag("ENABLE_LINKEDIN")
        ENABLE_PINTEREST = _flag("ENABLE_PINTEREST")
        ENABLE_PASTEBIN_SCAN = _flag("ENABLE_PASTEBIN_SCAN")
        ENABLE_IP_PROFILER = _flag("ENABLE_IP_PROFILER")
        ENABLE_DOMAIN_PROFILER = _flag("ENABLE_DOMAIN_PROFILER")

        # Tor
        if config.has_section("SETTINGS"):
            TOR_PROXY_HOST = (
                config.get("SETTINGS", "TOR_PROXY_HOST", fallback="127.0.0.1").strip()
                or "127.0.0.1"
            )
            try:
                TOR_PROXY_PORT = int(
                    config.get("SETTINGS", "TOR_PROXY_PORT", fallback="9150").strip() or "9150"
                )
            except ValueError:
                TOR_PROXY_PORT = 9150

        CONFIG_LOADED = True


def reload_settings_safe():
    """Wrapper that prevents GUI crashes from malformed config values."""
    try:
        reload_settings()
    except Exception as e:
        print(f"[!] reload_settings failed: {e}")


# ── Meta ──────────────────────────────────────────────────────────────────────
VERSION = "2.0.0"
APP_NAME = "OSINT Profiler — Automated Suspect Intelligence Platform"
