# scripts/smoke_tor.py
import os

from dotenv import load_dotenv

load_dotenv()

from modules.dark_web_checker import search_ahmia

print("TOR_ENABLED =", os.getenv("TOR_ENABLED"))
results = search_ahmia("test query", limit=5)
print(f"Results ({len(results)}):")
for i, r in enumerate(results, 1):
    print(f"{i}. {r.get('title')} -> {r.get('link')}")
