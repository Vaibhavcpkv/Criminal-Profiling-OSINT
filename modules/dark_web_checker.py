"""
Dark Web Checker — real Tor/Ahmia implementation.
Searches Ahmia.fi (clearnet + via Tor) for mentions of the target identifier.
Requires Tor to be running on localhost:9150 for .onion URL resolution.
"""

import requests
from bs4 import BeautifulSoup

try:
    from config.settings import REQUEST_TIMEOUT, TOR_PROXY_HOST, TOR_PROXY_PORT, USER_AGENT
except ImportError:
    TOR_PROXY_HOST = "127.0.0.1"
    TOR_PROXY_PORT = 9150
    REQUEST_TIMEOUT = 30
    USER_AGENT = "Mozilla/5.0"

_TOR_PROXIES = {
    "http": f"socks5h://{TOR_PROXY_HOST}:{TOR_PROXY_PORT}",
    "https": f"socks5h://{TOR_PROXY_HOST}:{TOR_PROXY_PORT}",
}


def reinit():
    """Re-read Tor proxy settings and rebuild _TOR_PROXIES after settings save."""
    global TOR_PROXY_HOST, TOR_PROXY_PORT, _TOR_PROXIES
    try:
        from config.settings import TOR_PROXY_HOST as _h
        from config.settings import TOR_PROXY_PORT as _p

        TOR_PROXY_HOST = _h
        TOR_PROXY_PORT = _p
    except ImportError:
        pass
    _TOR_PROXIES = {
        "http": f"socks5h://{TOR_PROXY_HOST}:{TOR_PROXY_PORT}",
        "https": f"socks5h://{TOR_PROXY_HOST}:{TOR_PROXY_PORT}",
    }


_CLEARNET_AHMIA = "https://ahmia.fi/search/"
_ONION_AHMIA = "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/search/"


def _tor_available() -> bool:
    """Return True if Tor SOCKS5 proxy is reachable and confirms a Tor exit."""
    try:
        r = requests.get(
            "https://check.torproject.org/api/ip",
            proxies=_TOR_PROXIES,
            timeout=10,
        )
        return r.status_code == 200 and r.json().get("IsTor", False)
    except Exception:
        return False


def search_dark_web(query: str, use_tor: bool = True) -> list[dict]:
    """
    Search Ahmia.fi for *query*. Uses Tor if available and *use_tor* is True,
    otherwise falls back to the Ahmia clearnet site.
    Returns list of {title, url, snippet, source, confidence, is_onion}.
    """
    print(f"[+] Dark web search: '{query}'")

    via_tor = use_tor and _tor_available()
    if use_tor and not via_tor:
        print("[!] Tor not available — using Ahmia clearnet endpoint.")

    base_url = _ONION_AHMIA if via_tor else _CLEARNET_AHMIA
    proxies = _TOR_PROXIES if via_tor else None
    headers = {"User-Agent": USER_AGENT}

    try:
        r = requests.get(
            base_url,
            params={"q": query},
            headers=headers,
            proxies=proxies,
            timeout=REQUEST_TIMEOUT,
        )
        if r.status_code != 200:
            print(f"[!] Ahmia returned HTTP {r.status_code}")
            return []
    except requests.RequestException as e:
        print(f"[X] Dark web search error: {e}")
        return []

    return _parse_ahmia(r.text, via_tor)


def _parse_ahmia(html: str, via_tor: bool) -> list[dict]:
    soup = BeautifulSoup(html, "html.parser")
    results = []

    for item in soup.select("li.result")[:20]:
        title_el = item.select_one("h4")
        url_el = item.select_one("cite")
        snippet_el = item.select_one("p")

        title = title_el.get_text(strip=True) if title_el else "Unknown"
        url = url_el.get_text(strip=True) if url_el else ""
        snippet = snippet_el.get_text(strip=True) if snippet_el else ""

        results.append(
            {
                "title": title,
                "url": url,
                "snippet": snippet[:300],
                "source": "Ahmia.fi (Tor)" if via_tor else "Ahmia.fi",
                "confidence": "medium",
                "is_onion": ".onion" in url,
            }
        )

    print(f"[✓] Dark web: {len(results)} results (via {'Tor' if via_tor else 'clearnet'})")
    return results


def check_dark_web_mentions(identifier: str) -> dict:
    """
    Convenience wrapper: search for an identifier and return structured results.
    """
    results = search_dark_web(identifier)
    return {
        "identifier": identifier,
        "mentions": results,
        "mention_count": len(results),
        "onion_count": sum(1 for r in results if r.get("is_onion")),
        "via_tor": any("Tor" in r.get("source", "") for r in results),
    }
