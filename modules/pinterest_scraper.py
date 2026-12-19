"""
Pinterest OSINT scraper via public profile page HTML parsing.
No API key required for public profiles.
"""

import json
import re

import requests

try:
    from config.settings import REQUEST_TIMEOUT, USER_AGENT
except ImportError:
    USER_AGENT = "Mozilla/5.0"
    REQUEST_TIMEOUT = 15


def scrape_pinterest_user(username: str) -> dict:
    """
    Scrape a public Pinterest profile.
    Returns empty dict if not found or request fails.
    """
    print(f"[+] Scraping Pinterest: {username}")

    url = f"https://www.pinterest.com/{username}/"
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept-Language": "en-US,en;q=0.9",
    }

    try:
        r = requests.get(url, headers=headers, timeout=REQUEST_TIMEOUT)
    except requests.RequestException as e:
        print(f"[X] Pinterest network error: {e}")
        return {}

    if r.status_code == 404:
        print(f"[!] Pinterest: user '{username}' not found.")
        return {}
    if r.status_code != 200:
        print(f"[!] Pinterest: HTTP {r.status_code}")
        return {}

    # ── Try __PWS_INITIAL_PROPS__ first (current Pinterest structure) ──────
    user_data = _extract_from_initial_props(r.text, username)

    # ── Fallback: try __PWS_DATA__ (legacy structure) ──────────────────────
    if not user_data:
        user_data = _extract_from_pws_data(r.text, username)

    if not user_data:
        print("[!] Pinterest: could not extract profile data.")
        return {}

    result = {
        "username": user_data.get("username", username),
        "full_name": user_data.get("full_name") or user_data.get("first_name"),
        "bio": user_data.get("about") or None,
        "website_url": user_data.get("website_url"),
        "followers": user_data.get("follower_count"),
        "following": user_data.get("following_count"),
        "board_count": user_data.get("board_count"),
        "pin_count": user_data.get("pin_count"),
        "is_verified": user_data.get("is_verified_merchant") or False,
        "profile_pic_url": user_data.get("image_large_url") or user_data.get("image_medium_url"),
        "profile_url": f"https://www.pinterest.com/{username}/",
        "location": user_data.get("location"),
    }

    print(
        f"[✓] Pinterest: {result.get('full_name', username)} — "
        f"{result.get('board_count', '?')} boards, {result.get('pin_count', '?')} pins, "
        f"{result.get('followers', '?')} followers"
    )
    return {k: v for k, v in result.items() if v is not None}


def _extract_from_initial_props(html: str, username: str) -> dict:
    """Extract user data from __PWS_INITIAL_PROPS__ script tag."""
    match = re.search(
        r'<script id="__PWS_INITIAL_PROPS__" type="application/json">(.+?)</script>',
        html,
        re.DOTALL,
    )
    if not match:
        return {}

    try:
        props = json.loads(match.group(1))
        redux = props.get("initialReduxState", {})
        resources = redux.get("resources", {})
        user_resource = resources.get("UserResource", {})

        # UserResource keys are stringified arrays like
        # '[["field_set_key","unauth_profile"],["username","pinterest"]]'
        for key, entry in user_resource.items():
            if not isinstance(entry, dict):
                continue
            data = entry.get("data", entry)
            if isinstance(data, dict) and data.get("username"):
                return data

    except (json.JSONDecodeError, KeyError, TypeError):
        pass

    return {}


def _extract_from_pws_data(html: str, username: str) -> dict:
    """Fallback: extract user data from __PWS_DATA__ (legacy)."""
    match = re.search(
        r'<script id="__PWS_DATA__" type="application/json">(.+?)</script>', html, re.DOTALL
    )
    if not match:
        return {}

    try:
        pws = json.loads(match.group(1))
        props = pws.get("props", {}).get("initialReduxState", {})
        users = props.get("users", {})
        return users.get(username.lower()) or (list(users.values())[0] if users else {})
    except (json.JSONDecodeError, KeyError, TypeError):
        pass

    return {}
