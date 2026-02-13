# app/services/search.py
import os, requests
from typing import List, Dict

BING_ENDPOINT = "https://api.bing.microsoft.com/v7.0/search"

def web_search(query: str, k: int = 5) -> List[Dict]:
    """
    Returns: [{"title": str, "url": str, "snippet": str}, ...]
    Safe no-op: if BING_API_KEY is missing, returns [] without raising.
    """
    key = os.getenv("BING_API_KEY")
    if not key:
        return []
    r = requests.get(
        BING_ENDPOINT,
        params={"q": query, "count": k, "textDecorations": False},
        headers={"Ocp-Apim-Subscription-Key": key},
        timeout=10
    )
    r.raise_for_status()
    data = r.json()
    items = (data.get("webPages") or {}).get("value", [])
    return [
        {"title": it.get("name"), "url": it.get("url"), "snippet": it.get("snippet")}
        for it in items
    ]
