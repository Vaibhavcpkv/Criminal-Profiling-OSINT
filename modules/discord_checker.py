"""
Discord username checker.
Uses Discord's pomelo username-availability endpoint to confirm existence.
No API key required — unauthenticated endpoint only.

Limitations:
  - Returns whether the username string is currently registered ("taken").
  - Does NOT return profile details (avatar, bio, ID) — Discord has no
    public unauthenticated endpoint for that.
  - Profile URLs require a numeric Snowflake ID, which we cannot derive
    from a username alone, so no profile_url is returned.
"""

import time

import requests

try:
    from config.settings import REQUEST_TIMEOUT, USER_AGENT
except ImportError:
    USER_AGENT = "Mozilla/5.0"
    REQUEST_TIMEOUT = 15


def check_discord_username(username: str) -> dict:
    """
    Check if a Discord username is registered (taken).
    Uses the pomelo username-availability endpoint (no auth needed).
    Returns dict with 'exists' key, or raises on network failure.
    """
    print(f"[+] Checking Discord: {username}")

    # Strip any legacy discriminator (#1234) from old-style usernames
    clean = username.split("#")[0].strip().lower()

    headers = {
        "User-Agent": USER_AGENT,
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Accept-Language": "en-US,en;q=0.9",
        "Origin": "https://discord.com",
        "Referer": "https://discord.com/",
    }

    def _do_request():
        return requests.post(
            "https://discord.com/api/v9/unique-username/username-attempt-unauthed",
            json={"username": clean},
            headers=headers,
            timeout=REQUEST_TIMEOUT,
        )

    r = _do_request()

    if r.status_code == 429:
        try:
            retry_after = float(r.json().get("retry_after", 10))
        except Exception:
            retry_after = 10
        if retry_after > 30:
            raise Exception(
                f"rate-limited — skipping (server requests {retry_after:.0f}s cooldown)"
            )
        print(
            f"[!] Discord: rate-limited for '{clean}' — waiting {retry_after:.0f}s then retrying..."
        )
        time.sleep(retry_after)
        r = _do_request()
        if r.status_code == 429:
            raise Exception("rate-limited on retry — skipping")

    if r.status_code == 200:
        try:
            taken = r.json().get("taken", False)
        except Exception:
            taken = False
        if taken:
            print(f"[+] Discord: '{clean}' is registered")
            return {
                "username": clean,
                "exists": True,
                "checked_sources": ["discord.com"],
            }
        else:
            print(f"[!] Discord: '{clean}' is not registered")
            return {
                "username": clean,
                "exists": False,
                "checked_sources": ["discord.com"],
            }

    if r.status_code == 400:
        try:
            data = r.json()
        except Exception:
            raise Exception(f"Discord API returned HTTP 400 with non-JSON body: {r.text[:200]}")
        errors = data.get("errors", {}).get("username", {}).get("_errors", [])
        codes = [e.get("code", "") for e in errors]

        # USERNAME_TOO_MANY_USERS — username is valid and taken by many accounts
        if "USERNAME_TOO_MANY_USERS" in codes:
            print(f"[+] Discord: '{clean}' is registered (multiple accounts match)")
            return {
                "username": clean,
                "exists": True,
                "note": "Multiple accounts share this username",
                "checked_sources": ["discord.com"],
            }

        # USERNAME_INVALID_CONTAINS / USERNAME_TOO_SHORT / USERNAME_TOO_LONG /
        # USERNAME_INVALID_CHARACTERS — format invalid, not an existence check
        error_msgs = [e.get("message", "") for e in errors]
        print(f"[!] Discord: '{clean}' username format rejected: {codes}")
        return {
            "username": clean,
            "exists": False,
            "note": f"Invalid username format: {'; '.join(error_msgs)}",
            "checked_sources": ["discord.com"],
        }

    # Any other status code (403, 5xx, etc.)
    raise Exception(f"Discord API returned HTTP {r.status_code}: {r.text[:200]}")
