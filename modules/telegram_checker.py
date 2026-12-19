"""
Telegram username checker via public t.me page scraping.
No API key or login required.
"""

import re

import requests
from bs4 import BeautifulSoup

try:
    from config.settings import REQUEST_TIMEOUT, USER_AGENT
except ImportError:
    USER_AGENT = "Mozilla/5.0"
    REQUEST_TIMEOUT = 15


def check_telegram_username(username: str) -> dict:
    """
    Check if a Telegram username exists and retrieve public profile info.
    Works for both personal accounts and channels/groups.
    Returns empty dict if not found or request fails.
    """
    print(f"[+] Checking Telegram: {username}")

    clean = username.lstrip("@")
    url = f"https://t.me/{clean}"

    headers = {"User-Agent": USER_AGENT}
    try:
        r = requests.get(url, headers=headers, timeout=REQUEST_TIMEOUT, allow_redirects=True)
    except requests.RequestException as e:
        print(f"[X] Telegram network error: {e}")
        return {}

    if r.status_code != 200:
        print(f"[!] Telegram: HTTP {r.status_code} for @{clean}")
        return {}

    soup = BeautifulSoup(r.text, "html.parser")

    # PRIMARY SIGNAL: real accounts always have a profile photo element on t.me.
    # Non-existent usernames render a shell page with no photo img at all.
    photo_el = soup.find("img", class_="tgme_page_photo_image")
    if not photo_el:
        print(f"[!] Telegram: @{clean} not found (no profile photo on page).")
        return {}

    # SECONDARY SIGNAL: catch known "not found" text variants Telegram may show
    desc_el_raw = soup.find("div", class_="tgme_page_description")
    if desc_el_raw:
        desc_text = desc_el_raw.get_text(strip=True).lower()
        _NOT_FOUND_PHRASES = [
            "no username",
            "username is not available",
            "this account has been deleted",
            "no telegram account with this username",
        ]
        if any(phrase in desc_text for phrase in _NOT_FOUND_PHRASES):
            print(f"[!] Telegram: @{clean} not found.")
            return {}

    result: dict = {
        "username": clean,
        "profile_url": url,
        "web_url": f"https://web.telegram.org/k/#@{clean}",
        "exists": True,
    }

    title_el = soup.find("div", class_="tgme_page_title")
    if title_el:
        result["display_name"] = title_el.get_text(strip=True)

    desc_el = soup.find("div", class_="tgme_page_description")
    if desc_el:
        bio = " ".join(desc_el.get_text(separator=" ").split())
        # Filter out Telegram's auto-generated default text (not a real bio)
        # Pattern: "If you have Telegram, you can contact @user right away."
        bio_lower = bio.lower()
        is_default = "you can contact" in bio_lower and "right away" in bio_lower
        if not is_default:
            result["description"] = bio

    extra_el = soup.find("div", class_="tgme_page_extra")
    if extra_el:
        extra = extra_el.get_text(strip=True)
        result["extra"] = extra
        # Try to extract subscriber count from "N subscribers" or "N members"
        m = re.search(r"([\d\s]+)\s*(subscribers|members|online)", extra, re.IGNORECASE)
        if m:
            count_str = m.group(1).replace(" ", "")
            try:
                result["subscriber_count"] = int(count_str)
            except ValueError:
                pass

    # photo_el already found above (used as existence gate)
    result["profile_pic_url"] = photo_el.get("src")

    print(f"[✓] Telegram: @{clean} found — {result.get('display_name', 'no name')}")
    return result
