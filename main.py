"""
OSINT Profiler - Criminal Profiling Using OSINT
Main entry point for the application
"""

import sys
from PyQt6.QtWidgets import QApplication
from ui.main_window import MainWindow
from app.db import init_db


def print_banner():
    """Print startup banner to console"""
    print("\n" + "="*70)
    print("🎯 OSINT PROFILER - Criminal Profiling Using OSINT")
    print("="*70)


def print_config_status():
    """Print API configuration status to console"""
    from config.settings import (
        REDDIT_CLIENT_ID, TWITTER_BEARER_TOKEN, 
        GITHUB_TOKEN, HIBP_API_KEY, VERSION, CONFIG_LOADED
    )
    
    print(f"\n📌 Version: {VERSION}")
    
    if CONFIG_LOADED:
        print("✅ Configuration loaded from config.ini")
    else:
        print("⚠️  config.ini not found - using defaults")
    
    print("\n🔑 API Configuration Status:")
    
    # Reddit
    if REDDIT_CLIENT_ID and REDDIT_CLIENT_ID != "YOUR_CLIENT_ID_HERE":
        print("  ✅ Reddit API: Configured")
    else:
        print("  ❌ Reddit API: Not configured")
    
    # Twitter
    if TWITTER_BEARER_TOKEN and TWITTER_BEARER_TOKEN != "YOUR_TOKEN_HERE":
        print("  ✅ Twitter API: Configured")
    else:
        print("  ❌ Twitter API: Not configured (Nitter fallback will be used)")
    
    # GitHub
    if GITHUB_TOKEN and GITHUB_TOKEN != "YOUR_TOKEN_HERE":
        print("  ✅ GitHub API: Configured")
    else:
        print("  ❌ GitHub API: Not configured (Public API will be used)")
    
    # HIBP
    if HIBP_API_KEY and HIBP_API_KEY != "YOUR_HIBP_KEY_HERE":
        print("  ✅ HIBP API: Configured")
    else:
        print("  ❌ HIBP API: Not configured (Breach checks disabled)")
    
    print("\n💡 Note: App works without API keys, but with limited functionality")
    print("   Add API keys to config.ini for full features")
    print("="*70 + "\n")


def main():
    """Main application entry point"""
    
    # Print startup information to console
    print_banner()
    print_config_status()
    
    # Initialize database
    print("🗄️  Initializing database...")
    init_db()
    print("✅ Database initialized\n")
    
    # Initialize logging
    try:
        from utils.logger import logger
        logger.info("="*50)
        logger.info("OSINT Profiler Application Starting")
        logger.info("="*50)
    except Exception as e:
        print(f"⚠️  Logging initialization failed: {e}")
    
    # Create Qt application
    print("🚀 Starting GUI application...")
    app = QApplication(sys.argv)
    app.setApplicationName("OSINT Profiler")
    app.setOrganizationName("OSINT Research")
    
    # Create and show main window
    window = MainWindow(db_manager=None)
    window.show()
    
    print("✅ Application started successfully!\n")
    print("="*70)
    print("📋 Press Ctrl+Q in the application to quit")
    print("="*70 + "\n")
    
    # Start event loop
    sys.exit(app.exec())


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n❌ Application interrupted by user (Ctrl+C)")
        sys.exit(0)
    except Exception as e:
        print(f"\n\n❌ Fatal error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
