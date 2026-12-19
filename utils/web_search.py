# utils/web_search.py
"""Shared web-mention search utility — dual-mode: Brave Search API (primary) + HTML scraping (fallback)."""

import random
import re
import time
from urllib.parse import quote_plus

import requests
from bs4 import BeautifulSoup

# ── Constants ─────────────────────────────────────────────────────────────────
_MAX_PAGES = 3  # hard page limit  (safety cap)
_MAX_RESULTS = 60  # hard result limit

# HTML scraping constants
_BASE_URL = "https://search.brave.com/search"
_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0.0.0 Safari/537.36"
)
_HEADERS = {
    "User-Agent": _UA,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate",
}

# Brave Search API constants
_BRAVE_API_URL = "https://api.search.brave.com/res/v1/web/search"

# Retry / backoff for HTML scraping on 429
_MAX_RETRIES_429 = 3
_BACKOFF_BASE = 2.0  # seconds — exponential backoff base

# ── API key ───────────────────────────────────────────────────────────────────
try:
    from config.settings import BRAVE_API_KEY as _BRAVE_API_KEY
except ImportError:
    _BRAVE_API_KEY = ""

_brave_api_key = _BRAVE_API_KEY or ""


def reinit():
    """Re-read Brave API key after hot reload."""
    global _brave_api_key
    try:
        from config.settings import BRAVE_API_KEY as _new

        _brave_api_key = _new or ""
    except ImportError:
        pass


# ── Phone number normalization ────────────────────────────────────────────────
def _normalize_phone_query(query: str) -> str:
    """If query looks like a phone number, return the national number (no country code).
    Most websites list phone numbers without the +CC prefix, so searching
    the national portion gets far better results.
    Falls back to the original query if phonenumbers is unavailable or parsing fails."""
    clean = re.sub(r"\D", "", query)
    # Only trigger for phone-like strings: starts with + or is 10-15 digits
    if not (
        query.strip().startswith("+")
        or (10 <= len(clean) <= 15 and len(clean) / max(len(query.strip()), 1) > 0.7)
    ):
        return query
    try:
        import phonenumbers

        parsed = phonenumbers.parse(query, None)
        if phonenumbers.is_possible_number(parsed):
            national = phonenumbers.national_significant_number(parsed)
            if national and len(national) >= 7:
                return national
    except Exception:
        pass
    # Fallback: just strip leading + and common country codes
    if clean and len(clean) >= 10:
        return clean
    return query


# ── HTML scraping helpers ─────────────────────────────────────────────────────
def _parse_page(soup: BeautifulSoup, seen_urls: set, mentions: list) -> int:
    """Parse one Brave Search results page; return count of NEW items added."""
    before = len(mentions)
    for result in soup.select("[data-type=web]"):
        title_a = result.select_one("a[href]")
        if not title_a:
            continue

        url = title_a.get("href", "")
        if not url.startswith("http"):
            continue
        if url in seen_urls:
            continue
        seen_urls.add(url)

        title_el = result.select_one(".title, h2, h3")
        title = title_el.get_text(strip=True) if title_el else title_a.get_text(strip=True)

        snippet_el = result.select_one("[class*=snippet]")
        snippet = snippet_el.get_text(strip=True) if snippet_el else ""

        if not title and not url:
            continue

        mentions.append(
            {
                "source": "Brave Search",
                "title": title or url,
                "url": url,
                "snippet": snippet,
                "confidence": "medium",
            }
        )

    return len(mentions) - before


# ── Mode 1: Brave Search API ─────────────────────────────────────────────────
def _search_via_api(search_query: str, original_query: str, max_pages: int) -> list | None:
    """
    Search using the official Brave Search API.
    Returns:
        list[dict]  — results on success
        None        — on failure (caller should fall back to scraping)
    Sets _api_auth_failed flag if 401/403 for potential key recovery.
    """
    if not _brave_api_key:
        return None

    mentions = []
    seen_urls = set()
    page_limit = min(max_pages, _MAX_PAGES)

    print(
        f"[*] Web Search (API): querying Brave API for '{original_query}' (max {page_limit} pages)"
    )

    session = requests.Session()
    session.headers.update(
        {
            "X-Subscription-Token": _brave_api_key,
            "Accept": "application/json",
        }
    )

    for page in range(page_limit):
        if len(mentions) >= _MAX_RESULTS:
            print(f"[*] Web Search (API): result cap ({_MAX_RESULTS}) reached")
            break

        # Brave API: count=20, offset=page*20
        params = {
            "q": f'"{search_query}"',
            "count": 20,
            "offset": page * 20,
        }

        try:
            resp = session.get(_BRAVE_API_URL, params=params, timeout=15)
        except requests.exceptions.RequestException as e:
            print(f"[!] Web Search (API): page {page + 1} — {type(e).__name__}: {e}")
            return None  # fall back to scraping

        if resp.status_code in (401, 403):
            print(
                f"[!] Web Search (API): AUTH ERROR (HTTP {resp.status_code}) — API key invalid or expired"
            )
            return "_auth_error"  # signal auth failure to caller

        if resp.status_code == 429:
            print("[!] Web Search (API): RATE LIMITED (429) — monthly quota may be exhausted")
            return None  # fall back to scraping

        if resp.status_code != 200:
            print(f"[!] Web Search (API): HTTP {resp.status_code}")
            return None  # fall back to scraping

        try:
            data = resp.json()
        except Exception:
            print("[!] Web Search (API): failed to parse JSON response")
            return None

        web_results = data.get("web", {}).get("results", [])
        added = 0
        for item in web_results:
            url = item.get("url", "")
            if not url.startswith("http") or url in seen_urls:
                continue
            seen_urls.add(url)

            title = item.get("title", "") or url
            snippet = item.get("description", "")

            mentions.append(
                {
                    "source": "Brave Search",
                    "title": title,
                    "url": url,
                    "snippet": snippet,
                    "confidence": "medium",
                }
            )
            added += 1

        print(f"[*] Web Search (API): page {page + 1} — +{added} results (total: {len(mentions)})")

        if added == 0:
            if page == 0:
                print("[*] Web Search (API): no results found for this query")
            break

        if page < page_limit - 1:
            time.sleep(0.3)  # polite delay between API pages

    total = len(mentions)
    if total > 0:
        print(f"[+] Web Search (API): completed — {total} mentions found for '{original_query}'")
    else:
        print(f"[-] Web Search (API): completed — 0 mentions found for '{original_query}'")

    return mentions


# ── Mode 2: HTML scraping with retry+backoff ──────────────────────────────────
def _search_via_scrape(search_query: str, original_query: str, max_pages: int) -> list:
    """
    Scrape Brave Search HTML with retry+backoff on 429.
    Always returns a list (possibly empty).
    """
    page_limit = min(max_pages, _MAX_PAGES)
    mentions = []
    seen_urls = set()
    encoded = "%22" + quote_plus(search_query) + "%22"

    session = requests.Session()
    session.headers.update(_HEADERS)

    mode_label = "Scrape+Fallback" if _brave_api_key else "Scrape"
    print(
        f"[*] Web Search ({mode_label}): starting Brave HTML query for '{original_query}' (max {page_limit} pages)"
    )

    for page in range(page_limit):
        if len(mentions) >= _MAX_RESULTS:
            print(
                f"[*] Web Search ({mode_label}): result cap ({_MAX_RESULTS}) reached — stopping early"
            )
            break

        url = f"{_BASE_URL}?q={encoded}&source=web&offset={page}"

        # Retry loop with exponential backoff on 429
        resp = None
        for attempt in range(_MAX_RETRIES_429):
            try:
                resp = session.get(url, timeout=15)
            except requests.exceptions.ConnectionError as e:
                print(f"[!] Web Search ({mode_label}): page {page + 1} — CONNECTION ERROR: {e}")
                resp = None
                break
            except requests.exceptions.Timeout:
                print(f"[!] Web Search ({mode_label}): page {page + 1} — TIMEOUT")
                resp = None
                break
            except requests.exceptions.RequestException as e:
                print(f"[!] Web Search ({mode_label}): page {page + 1} — {type(e).__name__}: {e}")
                resp = None
                break

            if resp is not None and resp.status_code == 429:
                delay = _BACKOFF_BASE * (2**attempt) + random.uniform(0, 1)
                print(
                    f"[!] Web Search ({mode_label}): page {page + 1} — 429 rate-limited, "
                    f"retry {attempt + 1}/{_MAX_RETRIES_429} in {delay:.1f}s"
                )
                time.sleep(delay)
                resp = None  # clear so we retry
                continue
            break  # got a non-429 response (or request failed)

        if resp is None:
            # All retries exhausted or connection error — stop pagination
            break

        if resp.status_code == 403:
            print(f"[!] Web Search ({mode_label}): page {page + 1} — BLOCKED (403)")
            break
        elif resp.status_code != 200:
            print(f"[!] Web Search ({mode_label}): page {page + 1} — HTTP {resp.status_code}")
            break

        soup = BeautifulSoup(resp.text, "html.parser")
        added = _parse_page(soup, seen_urls, mentions)
        print(
            f"[*] Web Search ({mode_label}): page {page + 1} — +{added} results (total: {len(mentions)})"
        )

        if added == 0:
            if page == 0:
                print(
                    f"[!] Web Search ({mode_label}): page 1 returned 0 results — possible bot block or CAPTCHA"
                )
            else:
                print(f"[*] Web Search ({mode_label}): no more results after page {page + 1}")
            break

        if page < page_limit - 1:
            time.sleep(0.5)  # polite delay between pages

    total = len(mentions)
    if total > 0:
        print(
            f"[+] Web Search ({mode_label}): completed — {total} mentions found for '{original_query}'"
        )
    else:
        print(f"[-] Web Search ({mode_label}): completed — 0 mentions found for '{original_query}'")

    return mentions


# ── Public API ────────────────────────────────────────────────────────────────
def search_web_mentions(query: str, max_pages: int = _MAX_PAGES) -> list:
    """
    Search for web mentions of a query string.

    Dual-mode:
      1. If Brave Search API key is configured → use the official API (fast, reliable).
      2. If API key missing OR API call fails → fall back to HTML scraping with retry+backoff.

    Phone numbers are automatically normalized to national format for better results.
    Returns list of dicts: {source, title, url, snippet, confidence}.
    """
    if not query:
        return []

    # Normalize phone numbers to national format for better search results
    search_query = _normalize_phone_query(query)
    if search_query != query:
        print(f"[*] Web Search: phone number detected, searching national format: '{search_query}'")

    page_limit = min(max_pages, _MAX_PAGES)

    auth_error = False

    # Mode 1: Try Brave Search API if key is configured
    if _brave_api_key:
        api_results = _search_via_api(search_query, query, page_limit)
        if api_results == "_auth_error":
            auth_error = True
            print("[*] Web Search: API auth failed, falling back to HTML scraping...")
        elif api_results is not None:
            return api_results
        else:
            print("[*] Web Search: API unavailable, falling back to HTML scraping...")

    # Mode 2: HTML scraping with retry+backoff
    scrape_results = _search_via_scrape(search_query, query, page_limit)

    # If API had an auth error, prepend a sentinel so the worker can trigger recovery
    if auth_error:
        scrape_results.insert(0, {"_brave_auth_error": True})

    return scrape_results
