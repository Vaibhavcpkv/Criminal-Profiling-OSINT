"""
Snapchat OSINT scraper — public profile & stories via multi-layer web parsing.
No API key required. Works with public accounts only.

Scraping strategy (applied in order, each fills gaps the previous missed):
  Layer 1 — __NEXT_DATA__ JSON  : Snapchat's Next.js app embeds the full
                                   structured profile payload here.
  Layer 2 — Open Graph / Twitter Card meta tags : always present in <head>.
  Layer 3 — JSON-LD structured data             : <script type="application/ld+json">
  Layer 4 — Regex on raw HTML / <title>          : last-resort name extraction.
"""

from __future__ import annotations

import html as _html_lib
import json
import re
from typing import Any

try:
    import requests
    from bs4 import BeautifulSoup

    from config.settings import REQUEST_TIMEOUT, USER_AGENT
except ImportError:
    USER_AGENT = "Mozilla/5.0"
    REQUEST_TIMEOUT = 30

# ── HTTP headers (mimic a real browser to avoid bot-detection blocks) ─────────
_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate, br",
    "Connection": "keep-alive",
    "Upgrade-Insecure-Requests": "1",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Cache-Control": "max-age=0",
    "DNT": "1",
}

# ── Text signals that indicate a profile does NOT exist ───────────────────────
_NOT_FOUND_SIGNALS = [
    "this page doesn't exist",
    "page not found",
    "this account doesn't exist",
    "sorry, this page isn't available",
    "user not found",
    "snapchatter not found",
    "we can't find the page",
    "no longer available",
]

# ── Boilerplate Snapchat bio text that carries no real user data ──────────────
_BIO_BOILERPLATE = [
    "snapchat lets you easily talk with friends",
    "the fastest way to share a moment",
    "life's more fun when you live in the moment",
    "use snapchat to talk and share",
]


# ── Helpers ───────────────────────────────────────────────────────────────────


def _safe_int(val: Any) -> int | None:
    """Convert value to int safely; return None on failure."""
    if val is None:
        return None
    try:
        return int(str(val).replace(",", "").replace(" ", "").replace(".", ""))
    except (ValueError, TypeError):
        return None


def _clean_bio(text: str) -> str:
    """Remove Snapchat boilerplate lines from a bio string."""
    if not text:
        return ""
    lower = text.lower()
    for bp in _BIO_BOILERPLATE:
        if bp in lower:
            return ""
    return text.strip()


def _deep_get(d: dict, *keys: str, default=None):
    """Safely navigate nested dict with multiple keys."""
    for k in keys:
        if not isinstance(d, dict):
            return default
        d = d.get(k, default)
        if d is None:
            return default
    return d


# ── Main scraper ──────────────────────────────────────────────────────────────


def scrape_snapchat_user(username: str) -> dict:
    """
    Scrape a public Snapchat profile.

    Returns a dict with all available profile fields on success.
    Returns {} if the profile does not exist, is private with no public data,
    or if a network / parsing error occurs.

    Return structure:
        username        (str)       Snapchat username (cleaned, no @)
        display_name    (str)       Display / full name shown on profile
        bio             (str)       Profile bio / description
        subscribers     (int|None)  Public subscriber count, None if hidden
        is_verified     (bool)      Official verified badge
        is_private      (bool)      True if account is set to private
        snapcode_url    (str)       URL of the snapcode QR image
        profile_pic_url (str)       Profile photo URL
        story_count     (int)       Number of public highlights / stories
        stories         (list)      Up to 20 stories: {title, view_count,
                                      timestamp, url, thumbnail}
        profile_url     (str)       https://www.snapchat.com/add/{username}
    """
    username = username.strip().lstrip("@")
    profile_url = f"https://www.snapchat.com/add/{username}"

    result: dict = {
        "username": username,
        "display_name": "",
        "bio": "",
        "subscribers": None,
        "is_verified": False,
        "is_private": False,
        "snapcode_url": "",
        "profile_pic_url": "",
        "story_count": 0,
        "stories": [],
        "profile_url": profile_url,
    }

    try:
        print(f"[+] Scraping Snapchat: {username}")

        session = requests.Session()
        r = session.get(
            profile_url,
            headers=_HEADERS,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True,
        )

        # 404 = definite not found
        if r.status_code == 404:
            print(f"[!] Snapchat: user '{username}' not found (404).")
            return {}

        if r.status_code != 200:
            print(f"[!] Snapchat: HTTP {r.status_code} for '{username}'.")
            return {}

        html = r.text
        html_lower = (
            _html_lib.unescape(html or "").replace("\u2019", "'").replace("\u2018", "'").lower()
        )

        # Text-based not-found detection
        if any(sig in html_lower for sig in _NOT_FOUND_SIGNALS):
            print(f"[!] Snapchat: user '{username}' not found (page text).")
            return {}

        # Private account flag (detect early — we still parse what we can)
        if "this account is private" in html_lower or "private account" in html_lower:
            result["is_private"] = True

        soup = BeautifulSoup(html, "html.parser")

        # ── Layer 1: __NEXT_DATA__ JSON ────────────────────────────────────────
        _next_tag = soup.find("script", {"id": "__NEXT_DATA__"})
        if _next_tag and _next_tag.string:
            try:
                nd = json.loads(_next_tag.string)
                props = _deep_get(nd, "props", "pageProps", default={})

                # Snapchat stores profile under several possible keys
                user_profile = (
                    props.get("userProfile")
                    or props.get("userData")
                    or props.get("profileData")
                    or {}
                )
                public_profile = props.get("publicProfileInfo") or props.get("publicProfile") or {}
                stories_raw = (
                    props.get("curatedHighlights")
                    or props.get("spotlightHighlights")
                    or props.get("stories")
                    or props.get("highlights")
                    or []
                )

                # Display name
                result["display_name"] = (
                    user_profile.get("displayName")
                    or user_profile.get("snapchatName")
                    or user_profile.get("title")
                    or public_profile.get("title")
                    or public_profile.get("displayName")
                    or ""
                )

                # Bio
                raw_bio = (
                    user_profile.get("bio")
                    or user_profile.get("description")
                    or public_profile.get("description")
                    or public_profile.get("bio")
                    or ""
                )
                result["bio"] = _clean_bio(raw_bio)

                # Subscriber count
                sub_raw = (
                    user_profile.get("subscriberCount")
                    or public_profile.get("subscriberCount")
                    or props.get("subscriberCount")
                )
                result["subscribers"] = _safe_int(sub_raw)

                # Verified
                result["is_verified"] = bool(
                    user_profile.get("isVerified")
                    or public_profile.get("isVerified")
                    or props.get("isVerified")
                )

                # Private (may also appear in props)
                if not result["is_private"]:
                    result["is_private"] = bool(
                        user_profile.get("isPrivate") or public_profile.get("isPrivate")
                    )

                # Snapcode URL
                result["snapcode_url"] = (
                    user_profile.get("snapcodeImageUrl")
                    or user_profile.get("snapcodeUrl")
                    or props.get("snapcodeImageUrl")
                    or public_profile.get("snapcodeImageUrl")
                    or ""
                )

                # Profile picture
                result["profile_pic_url"] = (
                    user_profile.get("profilePicUrl")
                    or user_profile.get("thumbnailUrl")
                    or user_profile.get("bitmoji3dUrl")
                    or public_profile.get("profilePicUrl")
                    or public_profile.get("thumbnailUrl")
                    or ""
                )

                # Stories / highlights
                if isinstance(stories_raw, list) and stories_raw:
                    result["story_count"] = len(stories_raw)
                    parsed_stories = []
                    for s in stories_raw[:20]:
                        if not isinstance(s, dict):
                            continue
                        parsed_stories.append(
                            {
                                "title": s.get("title") or s.get("storyTitle") or "",
                                "view_count": _safe_int(s.get("viewCount") or s.get("views")) or 0,
                                "timestamp": s.get("timestamp")
                                or s.get("createdAt")
                                or s.get("postedAt")
                                or "",
                                "url": s.get("shareUrl") or s.get("url") or s.get("storyUrl") or "",
                                "thumbnail": s.get("thumbnailUrl")
                                or s.get("previewUrl")
                                or s.get("imageUrl")
                                or "",
                            }
                        )
                    result["stories"] = parsed_stories

            except (json.JSONDecodeError, AttributeError, KeyError, TypeError) as ex:
                print(f"[!] Snapchat: __NEXT_DATA__ parse error: {ex}")

        # ── Layer 2: Open Graph + Twitter Card meta tags ───────────────────────
        def _meta(prop: str | None = None, name: str | None = None) -> str:
            tag = None
            if prop:
                tag = soup.find("meta", {"property": prop})
            if not tag and name:
                tag = soup.find("meta", {"name": name})
            return (tag.get("content") or "") if tag else ""

        og_title = _meta("og:title")
        og_desc = _meta("og:description")
        og_image = _meta("og:image")
        tw_title = _meta(name="twitter:title")
        tw_desc = _meta(name="twitter:description")
        tw_image = _meta(name="twitter:image")
        tw_image2 = _meta(name="twitter:image:src")

        if not result["display_name"]:
            raw = og_title or tw_title or ""
            # Snapchat OG title pattern: "DisplayName (@username) • Snapchat"
            m = re.match(r"^(.+?)\s*[\(@•|]", raw)
            result["display_name"] = m.group(1).strip() if m else raw.split("•")[0].strip()

        if not result["bio"]:
            result["bio"] = _clean_bio(og_desc or tw_desc or "")

        if not result["profile_pic_url"]:
            result["profile_pic_url"] = og_image or tw_image or tw_image2 or ""

        # ── Layer 3: JSON-LD structured data ──────────────────────────────────
        for ld_tag in soup.find_all("script", {"type": "application/ld+json"}):
            try:
                ld = json.loads(ld_tag.string or "{}")
                if isinstance(ld, list):
                    ld = ld[0] if ld else {}
                if not isinstance(ld, dict):
                    continue
                if not result["display_name"] and ld.get("name"):
                    result["display_name"] = str(ld["name"])
                if not result["bio"] and ld.get("description"):
                    result["bio"] = _clean_bio(str(ld["description"]))
                if not result["profile_pic_url"]:
                    img = ld.get("image")
                    if isinstance(img, str):
                        result["profile_pic_url"] = img
                    elif isinstance(img, dict):
                        result["profile_pic_url"] = img.get("url") or img.get("contentUrl") or ""
                if result["subscribers"] is None and ld.get("interactionStatistic"):
                    for stat in (
                        ld["interactionStatistic"]
                        if isinstance(ld["interactionStatistic"], list)
                        else [ld["interactionStatistic"]]
                    ):
                        if "Follow" in str(stat.get("interactionType", "")):
                            result["subscribers"] = _safe_int(stat.get("userInteractionCount"))
                            break
            except (json.JSONDecodeError, AttributeError, TypeError):
                continue

        # ── Layer 4: Regex / <title> fallback ─────────────────────────────────
        if not result["display_name"]:
            title_tag = soup.find("title")
            if title_tag:
                t = title_tag.get_text(strip=True)
                # "DisplayName (@username) • Snapchat"  or  "DisplayName | Snapchat"
                m = re.match(r"^(.+?)\s*(?:[\(@•|]|\bSnapchat\b)", t)
                result["display_name"] = m.group(1).strip() if m else t.split("|")[0].strip()

        # Snapcode sometimes embedded as <img> with recognisable src pattern
        if not result["snapcode_url"]:
            sc_img = soup.find("img", src=re.compile(r"snapcode|bitmoji|friendmoji", re.I))
            if sc_img:
                result["snapcode_url"] = sc_img.get("src", "")

        # ── Final validation ───────────────────────────────────────────────────
        # If we have nothing beyond the username itself, check for a redirect
        # away from the profile (Snapchat redirects unknown users to /explore).
        has_real_data = (
            (result["display_name"] and result["display_name"] != username)
            or result["bio"]
            or result["subscribers"] is not None
            or result["profile_pic_url"]
        )
        if not has_real_data:
            final_url = getattr(r, "url", "")
            if final_url and username.lower() not in final_url.lower():
                print(f"[!] Snapchat: user '{username}' not found (redirected to {final_url}).")
                return {}

        # Fallback: use username as display name if still empty
        if not result["display_name"]:
            result["display_name"] = username

        sub_str = (
            f"{result['subscribers']} subscribers"
            if result["subscribers"] is not None
            else "subscribers hidden"
        )
        print(
            f"[✓] Snapchat: found @{username} — '{result['display_name']}', {sub_str}, "
            f"{result['story_count']} stories"
        )
        return result

    except requests.RequestException as e:
        print(f"[X] Snapchat network error: {e}")
        return {}
    except Exception as e:
        print(f"[X] Snapchat: unexpected error: {e}")
        return {}
