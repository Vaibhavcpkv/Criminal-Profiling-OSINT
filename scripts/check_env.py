# scripts/check_env.py
import os

from dotenv import load_dotenv

load_dotenv()
print("DB_URL =", os.getenv("DB_URL"))
print("REDDIT_CLIENT_ID set?", bool(os.getenv("REDDIT_CLIENT_ID")))
print("BING_API_KEY set?", bool(os.getenv("BING_API_KEY")))
print("TOR_ENABLED =", os.getenv("TOR_ENABLED"))
