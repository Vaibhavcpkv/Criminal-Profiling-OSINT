"""
Paste site scanner — multi-source, fully-logged.

Sources tried in priority order:
  1. IntelX API   — if INTELX_API_KEY is set  (best coverage, indexes pastes/leaks)
  2. Bing Search  — if BING_API_KEY is set     (broad web coverage)
  3. HIBP Pastes  — if HIBP_API_KEY is set AND identifier is an email address

All major public DuckDuckGo / Yahoo / Bing HTML scraping routes are bot-blocked;
reliable results require at least one API key (free tiers available for all three).

Return value of scan_pastebin()
--------------------------------
A dict with four keys:
  results         — list[dict]  the filtered paste findings
  sources_ok      — list[str]   sources that ran without error (even if 0 hits)
  sources_failed  — dict        {source_name: reason_string} for sources that errored
  sources_skipped — list[str]   sources that had no key configured / were skipped

The function may still raise _BingAuthError when the Bing key is configured but
rejected with HTTP 401/403 — callers (worker.py) catch this to show a recovery
popup and optionally retry.  All other per-source errors are captured internally
and returned in sources_failed rather than propagated.
"""

import re
import time
from urllib.parse import unquote

import requests

try:
    from config.settings import (
        BING_API_KEY,
        HIBP_API_KEY,
        INTELX_API_KEY,
        REQUEST_TIMEOUT,
        USER_AGENT,
    )
except ImportError:
    BING_API_KEY = ""
    INTELX_API_KEY = ""
    HIBP_API_KEY = ""
    USER_AGENT = "Mozilla/5.0"
    REQUEST_TIMEOUT = 15


def reinit():
    """Re-read API keys after hot reload."""
    global BING_API_KEY, INTELX_API_KEY, HIBP_API_KEY
    try:
        from config.settings import BING_API_KEY as _b
        from config.settings import HIBP_API_KEY as _h
        from config.settings import INTELX_API_KEY as _i

        BING_API_KEY = _b
        INTELX_API_KEY = _i
        HIBP_API_KEY = _h
    except ImportError:
        pass


class _BingAuthError(Exception):
    """Raised when Bing rejects the API key with 401/403."""


# URLs matching these patterns are NOT actual pastes
_JUNK_URL_PATTERNS = re.compile(
    r"(cdn-cgi|/styles/|/fonts/|/assets/|/static/|\.woff|\.css|\.js|\.png|\.jpg|\.svg|\.ico|/api/)",
    re.IGNORECASE,
)

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def scan_pastebin(identifier: str) -> dict:
    """
    Search for pastes mentioning *identifier* across paste-site sources.

    Returns:
        {
          "results":         list[dict],   # {title, url, snippet, source, confidence}
          "sources_ok":      list[str],
          "sources_failed":  dict,         # {source: reason}
          "sources_skipped": list[str],
        }
    Raises:
        _BingAuthError  — if Bing key is configured but rejected (caller handles popup)
    """
    print(f"[+] Pastebin scan for: {identifier}")

    result = {
        "results": [],
        "sources_ok": [],
        "sources_failed": {},
        "sources_skipped": [],
    }

    raw: list[dict] = []

    # ── 1. IntelX ────────────────────────────────────────────────────────────
    if INTELX_API_KEY:
        try:
            intelx_hits = _intelx_search(identifier)
            raw.extend(intelx_hits)
            result["sources_ok"].append("IntelX")
        except Exception as e:
            result["sources_failed"]["IntelX"] = str(e)
            print(f"[X] IntelX paste error: {e}")
    else:
        result["sources_skipped"].append("IntelX")

    # ── 2. Bing ───────────────────────────────────────────────────────────────
    if BING_API_KEY:
        try:
            bing_hits = _bing_search(identifier)  # may raise _BingAuthError
            raw.extend(bing_hits)
            result["sources_ok"].append("Bing")
        except _BingAuthError:
            raise  # propagate so worker can show recovery popup
        except Exception as e:
            result["sources_failed"]["Bing"] = str(e)
            print(f"[X] Bing paste error: {e}")
    else:
        result["sources_skipped"].append("Bing")

    # ── 3. HIBP Pastes (email only) ────────────────────────────────────────
    if HIBP_API_KEY and _EMAIL_RE.match(identifier):
        try:
            hibp_hits = _hibp_pastes(identifier)
            raw.extend(hibp_hits)
            result["sources_ok"].append("HIBP Pastes")
        except Exception as e:
            result["sources_failed"]["HIBP Pastes"] = str(e)
            print(f"[X] HIBP pastes error: {e}")
    elif not HIBP_API_KEY:
        result["sources_skipped"].append("HIBP Pastes")
    # else: HIBP available but identifier isn't an email — silently skip

    # ── Deduplicate + filter ─────────────────────────────────────────────────
    result["results"] = _filter_results(raw, identifier)

    total = len(result["results"])
    ok = result["sources_ok"]
    print(f"[+] Paste scan: {total} mentions -- sources ok: {ok}")
    return result


# ─── Source implementations ──────────────────────────────────────────────────


def _intelx_search(identifier: str) -> list[dict]:
    """Search IntelX for paste/leak mentions of identifier."""
    print(f"[+] IntelX paste: searching '{identifier}'...")
    search_url = "https://free.intelx.io/intelligent/search"
    headers = {"x-key": INTELX_API_KEY, "Content-Type": "application/json"}
    payload = {
        "term": identifier,
        "buckets": [],  # empty = search all (free tier rejects specific bucket IDs)
        "lookuplevel": 0,
        "maxresults": 20,
        "timeout": 20,
        "sort": 4,
        "media": 0,
        "terminate": [],
    }

    _INTELX_TIMEOUT = 30  # free tier can be slow; independent of global REQUEST_TIMEOUT

    r = requests.post(search_url, headers=headers, json=payload, timeout=_INTELX_TIMEOUT)
    _raise_intelx_errors(r)
    r.raise_for_status()

    sid = r.json().get("id")
    if not sid:
        print("[!] IntelX: no search ID returned")
        return []

    time.sleep(2)
    results_r = requests.get(
        f"https://free.intelx.io/intelligent/search/result?id={sid}&limit=20",
        headers=headers,
        timeout=_INTELX_TIMEOUT,
    )
    _raise_intelx_errors(results_r)
    if results_r.status_code == 404:
        print("[!] IntelX: no records found for search ID")
        return []
    results_r.raise_for_status()

    records = results_r.json().get("records") or []
    print(f"[+] IntelX paste: {len(records)} records")
    return [
        {
            "title": rec.get("name", "IntelX Record"),
            "url": f"https://intelx.io/?did={rec.get('storageid', '')}",
            "snippet": rec.get("bucket", ""),
            "source": "IntelX",
            "confidence": "high",
        }
        for rec in records
    ]


def _raise_intelx_errors(r: requests.Response) -> None:
    """Raise descriptive exceptions for IntelX auth/payment errors."""
    if r.status_code == 402:
        raise Exception("Payment Required — free tier no longer available")
    if r.status_code in (401, 403):
        raise Exception(f"Authentication failed (HTTP {r.status_code})")


def _bing_search(identifier: str) -> list[dict]:
    """Search Bing Web Search API for paste-site mentions. Raises _BingAuthError on key rejection."""
    query = f'"{identifier}" site:pastebin.com OR site:paste.ee OR site:ghostbin.com OR site:hastebin.com OR site:rentry.co'
    url = "https://api.bing.microsoft.com/v7.0/search"
    headers = {"Ocp-Apim-Subscription-Key": BING_API_KEY}
    params = {"q": query, "count": 20, "mkt": "en-US"}

    r = requests.get(url, headers=headers, params=params, timeout=REQUEST_TIMEOUT)
    if r.status_code in (401, 403):
        raise _BingAuthError(f"Bing API key rejected (HTTP {r.status_code})")
    r.raise_for_status()

    items = r.json().get("webPages", {}).get("value", [])
    return [
        {
            "title": item.get("name", ""),
            "url": item.get("url", ""),
            "snippet": item.get("snippet", ""),
            "source": _paste_source(item.get("url", "")),
            "confidence": "medium",
        }
        for item in items
    ]


def _hibp_pastes(email: str) -> list[dict]:
    """
    Check HIBP Pastes endpoint for email mentions.
    Only works for email addresses. Free endpoint with HIBP v3 key.
    """
    print(f"[+] HIBP Pastes: checking '{email}'...")
    url = f"https://haveibeenpwned.com/api/v3/pasteaccount/{email}"
    headers = {
        "hibp-api-key": HIBP_API_KEY,
        "user-agent": USER_AGENT,
    }
    r = requests.get(url, headers=headers, timeout=REQUEST_TIMEOUT)
    if r.status_code == 404:
        print("[✓] HIBP Pastes: no pastes found")
        return []
    if r.status_code == 401:
        raise Exception("HIBP API key rejected")
    r.raise_for_status()

    pastes = r.json() or []
    print(f"[+] HIBP Pastes: {len(pastes)} pastes found")
    return [
        {
            "title": p.get("Title") or p.get("Source", "HIBP Paste"),
            "url": f"https://pastebin.com/{p['Id']}"
            if p.get("Source", "").lower() == "pastebin" and p.get("Id")
            else "",
            "snippet": f"Email found in paste — Source: {p.get('Source', '')} — {p.get('EmailCount', 0)} emails",
            "source": "HIBP Pastes",
            "confidence": "high",
        }
        for p in pastes
    ]


# ─── Filtering / helpers ─────────────────────────────────────────────────────


def _filter_results(results: list[dict], identifier: str) -> list[dict]:
    """Remove false positives: junk URLs, binary content, duplicates."""
    filtered = []
    seen_urls = set()

    for r in results:
        url = r.get("url", "")
        snippet = r.get("snippet", "")
        title = r.get("title", "")
        source = r.get("source", "")

        if _JUNK_URL_PATTERNS.search(url):
            continue

        if url and url in seen_urls:
            continue
        if url:
            seen_urls.add(url)

        if snippet and _is_binary_content(snippet):
            continue

        # For Bing results, verify identifier appears in title/snippet
        if source not in ("IntelX", "HIBP Pastes"):
            id_lower = identifier.lower()
            if id_lower not in snippet.lower() and id_lower not in title.lower():
                continue

        filtered.append(r)

    return filtered


def _is_binary_content(text: str) -> bool:
    if not text:
        return False
    non_printable = sum(1 for c in text if ord(c) < 32 and c not in "\n\r\t")
    replacement = text.count("\ufffd")
    total = len(text)
    return total > 0 and (non_printable + replacement) / total > 0.1


def _paste_source(url: str) -> str:
    if "pastebin.com" in url:
        return "Pastebin"
    if "paste.ee" in url:
        return "Paste.ee"
    if "ghostbin" in url:
        return "Ghostbin"
    if "hastebin" in url:
        return "Hastebin"
    if "rentry.co" in url:
        return "Rentry"
    return "Paste site"
