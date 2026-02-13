"""
Configuration Settings
Centralized configuration for the OSINT Profiler
"""

import os
import configparser
from pathlib import Path

# Base Directory
BASE_DIR = Path(__file__).resolve().parent.parent

# Database
DATABASE_PATH = BASE_DIR / "data" / "osint.db"
DATABASE_URL = f"sqlite:///{DATABASE_PATH}"

# Load config.ini
config = configparser.ConfigParser()
config_file = BASE_DIR / "config.ini"

# Default values
TWITTER_BEARER_TOKEN = ""
TWITTER_API_KEY = ""
TWITTER_API_SECRET = ""
TWITTER_ACCESS_TOKEN = ""
TWITTER_ACCESS_SECRET = ""

REDDIT_CLIENT_ID = ""
REDDIT_CLIENT_SECRET = ""
REDDIT_USER_AGENT = "OSINT-Profiler/1.0"

GITHUB_TOKEN = ""

HIBP_API_KEY = ""

DEBUG = False
MAX_RETRIES = 3
REQUEST_TIMEOUT = 30

CONFIG_LOADED = False

# Read from config.ini if exists
if config_file.exists():
    try:
        config.read(config_file, encoding='utf-8')
        
        # API Keys section
        if config.has_section("API_KEYS"):
            HIBP_API_KEY = config.get("API_KEYS", "HIBP_API_KEY", fallback="")
        
        # Twitter API
        if config.has_section("TWITTER_API"):
            TWITTER_BEARER_TOKEN = config.get("TWITTER_API", "BEARER_TOKEN", fallback="")
            TWITTER_API_KEY = config.get("TWITTER_API", "API_KEY", fallback="")
            TWITTER_API_SECRET = config.get("TWITTER_API", "API_SECRET", fallback="")
            TWITTER_ACCESS_TOKEN = config.get("TWITTER_API", "ACCESS_TOKEN", fallback="")
            TWITTER_ACCESS_SECRET = config.get("TWITTER_API", "ACCESS_SECRET", fallback="")
        
        # Reddit API
        if config.has_section("REDDIT_API"):
            REDDIT_CLIENT_ID = config.get("REDDIT_API", "CLIENT_ID", fallback="")
            REDDIT_CLIENT_SECRET = config.get("REDDIT_API", "CLIENT_SECRET", fallback="")
            REDDIT_USER_AGENT = config.get("REDDIT_API", "USER_AGENT", fallback="OSINT-Profiler/1.0")
        
        # GitHub API
        if config.has_section("GITHUB_API"):
            GITHUB_TOKEN = config.get("GITHUB_API", "TOKEN", fallback="")
        
        # Settings
        if config.has_section("SETTINGS"):
            DEBUG = config.get("SETTINGS", "DEBUG", fallback="False").lower() == "true"
            MAX_RETRIES = config.getint("SETTINGS", "MAX_RETRIES", fallback=3)
            REQUEST_TIMEOUT = config.getint("SETTINGS", "REQUEST_TIMEOUT", fallback=30)
        
        CONFIG_LOADED = True
        
    except Exception as e:
        CONFIG_LOADED = False
else:
    # Fallback to environment variables if config.ini doesn't exist
    TWITTER_BEARER_TOKEN = os.getenv("TWITTER_BEARER_TOKEN", "")
    TWITTER_API_KEY = os.getenv("TWITTER_API_KEY", "")
    TWITTER_API_SECRET = os.getenv("TWITTER_API_SECRET", "")
    TWITTER_ACCESS_TOKEN = os.getenv("TWITTER_ACCESS_TOKEN", "")
    TWITTER_ACCESS_SECRET = os.getenv("TWITTER_ACCESS_SECRET", "")
    
    REDDIT_CLIENT_ID = os.getenv("REDDIT_CLIENT_ID", "")
    REDDIT_CLIENT_SECRET = os.getenv("REDDIT_CLIENT_SECRET", "")
    REDDIT_USER_AGENT = os.getenv("REDDIT_USER_AGENT", "OSINT-Profiler/1.0")
    
    GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")
    
    HIBP_API_KEY = os.getenv("HIBP_API_KEY", "")
    
    DEBUG = os.getenv("DEBUG", "False").lower() == "true"

# Output Directories
REPORTS_DIR = BASE_DIR / "reports"
LOGS_DIR = BASE_DIR / "logs"
EXPORTS_DIR = BASE_DIR / "exports"
DATA_DIR = BASE_DIR / "data"

# Create directories if they don't exist
for directory in [REPORTS_DIR, LOGS_DIR, EXPORTS_DIR, DATA_DIR]:
    directory.mkdir(parents=True, exist_ok=True)

# Timeouts (seconds)
SCAN_TIMEOUT = 300

# Scraping Settings
RETRY_DELAY = 2  # seconds

# User Agent
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

# Rate Limiting
RATE_LIMIT_DELAY = 1  # seconds between requests

# Display Settings
MAX_TWEETS_DISPLAY = 10
MAX_REDDIT_POSTS = 10
MAX_GITHUB_REPOS = 10
MAX_DARK_WEB_RESULTS = 20

# Logging
LOG_LEVEL = "INFO"
LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
LOG_FILE = LOGS_DIR / "osint_profiler.log"

# Feature Flags
ENABLE_TWITTER = True
ENABLE_REDDIT = True
ENABLE_GITHUB = True
ENABLE_DARK_WEB = True
ENABLE_PHONE_LOOKUP = True
ENABLE_EMAIL_LOOKUP = True
ENABLE_SHERLOCK = True

# Performance
THREAD_POOL_SIZE = 5
ENABLE_CACHING = True
CACHE_EXPIRY = 3600  # seconds (1 hour)

# Security
SANITIZE_INPUTS = True
VALIDATE_URLS = True

# UI Settings
WINDOW_WIDTH = 1200
WINDOW_HEIGHT = 800
THEME = "default"

# Version
VERSION = "1.0.0"
APP_NAME = "OSINT Profiler - Criminal Profiling Using OSINT"
