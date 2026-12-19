"""
Twitch OSINT scraper using the public Twitch API (no auth required for basic endpoints).
"""

import html as _html_lib
import json
import re

import requests

try:
    from config.settings import REQUEST_TIMEOUT, USER_AGENT
except ImportError:
    USER_AGENT = "Mozilla/5.0"
    REQUEST_TIMEOUT = 15

# Twitch embeds user data in their public channel pages as JSON
_HELIX_USERS = "https://api.twitch.tv/helix/users"


def scrape_twitch_user(username: str) -> dict:
    """
    Scrape a Twitch profile.
    Falls back to HTML scraping if API key is not configured.
    Returns empty dict on failure.
    """
    print(f"[+] Scraping Twitch: {username}")

    # ── Try HTML page scraping (no auth needed) ───────────────────────────────
    url = f"https://www.twitch.tv/{username}"
    headers = {
        "User-Agent": USER_AGENT,
        "Accept-Language": "en-US,en;q=0.9",
    }
    try:
        r = requests.get(url, headers=headers, timeout=REQUEST_TIMEOUT)
        if r.status_code == 404:
            print(f"[!] Twitch: channel '{username}' not found.")
            return {}
        if r.status_code != 200:
            print(f"[!] Twitch: HTTP {r.status_code}")
            return {}
    except requests.RequestException as e:
        print(f"[X] Twitch network error: {e}")
        return {"_skipped": True, "_reason": f"Twitch network/SSL error: {type(e).__name__}"}

    # Check for known not-found signals before parsing.
    # Twitch returns 200 for non-existent channels with a generic page.
    page_lower = (
        _html_lib.unescape(r.text or "").replace("\u2019", "'").replace("\u2018", "'").lower()
    )
    NOT_FOUND_SIGNALS = [
        "sorry. unless you've got a time machine",
        "this channel doesn't exist",
        "channel not found",
        "page not found",
    ]
    if any(signal in page_lower for signal in NOT_FOUND_SIGNALS):
        print(f"[!] Twitch: channel '{username}' does not exist.")
        return {}

    # Extract the Apollo / relay state JSON embedded in the page.
    # channel_id is ONLY present for real, existing channels — this is
    # the most reliable existence signal Twitch embeds in its HTML.
    match = re.search(r'"channel":\{"id":"(\d+)"', r.text)
    channel_id = match.group(1) if match else None

    # Open Graph meta tags
    og_title = re.search(r'<meta property="og:title" content="([^"]+)"', r.text)
    og_desc = re.search(r'<meta property="og:description" content="([^"]+)"', r.text)
    og_image = re.search(r'<meta property="og:image" content="([^"]+)"', r.text)

    display_name = og_title.group(1) if og_title else None
    description = og_desc.group(1) if og_desc else None

    # No channel_id AND no meaningful OG data = channel does not exist.
    # Twitch auto-populates some generic OG tags from the URL even for
    # non-existent channels, so require channel_id as the hard signal.
    if not channel_id:
        print(f"[!] Twitch: no channel data found for '{username}' — treating as not found.")
        return {}

    result: dict = {
        "username": username,
        "profile_url": url,
        "channel_id": channel_id,
    }
    if display_name:
        result["display_name"] = display_name
    if description:
        result["description"] = description
    if og_image:
        result["profile_pic_url"] = og_image.group(1)

    # Try to pull structured JSON from __twilight_state__
    twilight = re.search(
        r"window\.__twilight_state__\s*=\s*({.+?});\s*</script>", r.text, re.DOTALL
    )
    if twilight:
        try:
            tw_data = json.loads(twilight.group(1))
            tw_data.get("contextualData", {}).get("queryParams", {})
            result["raw_metadata_available"] = True
        except Exception:
            pass

    print(f"[✓] Twitch: {username} found (channel_id={channel_id})")
    return result
