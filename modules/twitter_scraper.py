# modules/twitter_scraper.py

import html as _html_lib
import re
import time

import requests
from bs4 import BeautifulSoup

try:
    from selenium import webdriver
    from selenium.webdriver.chrome.options import Options
    from selenium.webdriver.chrome.service import Service
    from selenium.webdriver.common.by import By
    from webdriver_manager.chrome import ChromeDriverManager
except ImportError:  # Headless / minimal environments still support _try_fxtwitter_api
    webdriver = Options = Service = By = ChromeDriverManager = None


def _try_fxtwitter_api(username: str) -> dict | None:
    """
    Fast, key-free public X/Twitter profile lookup via api.fxtwitter.com (~0.4s).
    Returns:
      - populated profile dict if account exists (HTTP 200, code=200)
      - empty-fields dict (confirmed not found) if HTTP 404 / code=404
      - None if the service is unreachable or returned non-JSON (caller may fallback)
    """
    clean = (username or "").strip().lstrip("@")
    # X handles are 1..15 ASCII word chars; longer handles cannot exist on X
    if not clean or len(clean) > 15 or not re.match(r"^[A-Za-z0-9_]{1,15}$", clean):
        return {
            "display_name": None,
            "bio": None,
            "followers": None,
            "following": None,
            "location": None,
            "joined": None,
            "tweets": [],
        }
    for endpoint in (
        f"https://api.fxtwitter.com/{clean}",
        f"https://api.vxtwitter.com/{clean}",
    ):
        try:
            r = requests.get(
                endpoint,
                headers={"User-Agent": "OSINT-Profiler/2.1", "Accept": "application/json"},
                timeout=12,
            )
            ctype = (r.headers.get("Content-Type") or "").lower()
            if "json" not in ctype and not r.text.lstrip().startswith("{"):
                continue
            payload = r.json()
            code = payload.get("code", r.status_code)
            if r.status_code == 404 or code == 404:
                print(f"[!] Twitter/X: @{clean} confirmed not found (404).")
                return {
                    "display_name": None,
                    "bio": None,
                    "followers": None,
                    "following": None,
                    "location": None,
                    "joined": None,
                    "tweets": [],
                }
            u = (
                payload.get("user")
                if isinstance(payload.get("user"), dict)
                else (payload if payload.get("screen_name") else None)
            )
            if r.status_code == 200 and u:
                followers = (
                    u.get("followers")
                    if u.get("followers") is not None
                    else u.get("followers_count")
                )
                following = (
                    u.get("following")
                    if u.get("following") is not None
                    else u.get("following_count")
                )
                print(
                    f"[+] Twitter/X: found @{u.get('screen_name', clean)} ({followers or 0} followers)"
                )
                return {
                    "display_name": u.get("name") or clean,
                    "bio": u.get("description") or None,
                    "followers": followers,
                    "following": following,
                    "location": u.get("location") or None,
                    "joined": u.get("joined") or u.get("created_at") or None,
                    "tweets_count": u.get("tweets") or u.get("statuses_count"),
                    "website": u.get("website") or None,
                    "avatar_url": u.get("avatar_url") or u.get("profile_image_url") or None,
                    "tweets": [],
                }
        except Exception as e:
            print(f"[!] Twitter fast API mirror unavailable ({e}) — trying next...")
    return None


def scrape_twitter_profile(username):
    """
    Scrapes Twitter/X profile:
      1. Fast key-free JSON lookup via api.fxtwitter.com (~0.4s, no login wall).
      2. Headless Chrome fallback if fast lookup is unreachable.
    """
    print(f"\n[+] Scraping Twitter profile for username: {username}...")

    fast = _try_fxtwitter_api(username)
    if fast is not None:
        return fast

    data = {"display_name": None, "bio": None, "followers": None, "joined": None, "tweets": []}

    # Setup Chrome options
    options = Options()
    options.add_argument("--headless=new")
    options.add_argument("--log-level=3")
    options.add_argument("--disable-gpu")
    options.add_argument("--no-sandbox")
    options.add_argument("--disable-dev-shm-usage")
    options.add_argument("--window-size=1280,2400")
    options.add_argument(
        "--user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    )

    # Auto-install correct ChromeDriver
    service = Service(ChromeDriverManager().install())
    driver = None

    try:
        driver = webdriver.Chrome(service=service, options=options)
        driver.set_page_load_timeout(30)

        # Load profile
        url = f"https://twitter.com/{username}"
        driver.get(url)
        time.sleep(4)

        # Scroll to load content
        for _ in range(4):
            try:
                driver.execute_script("window.scrollBy(0, 900);")
            except Exception:
                pass
            time.sleep(1.0)

        # Parse with BeautifulSoup
        soup = BeautifulSoup(driver.page_source or "", "lxml")

        # Extract display name
        try:
            dname = soup.find("div", {"data-testid": "UserName"})
            if dname:
                for sp in dname.find_all("span"):
                    t = sp.get_text(strip=True)
                    if t and not t.startswith("@"):
                        data["display_name"] = t
                        break
        except Exception:
            pass

        # Extract bio
        try:
            bio = soup.find("div", {"data-testid": "UserDescription"})
            if bio:
                data["bio"] = bio.get_text(" ", strip=True)
        except Exception:
            pass

        # Extract followers
        page_text = soup.get_text(" ", strip=True)
        try:
            m = re.search(r"([\d\.,]+\s*[KkMm]?)\s+Followers", page_text)
            if m:
                raw = m.group(1).replace(",", "")
                if raw.lower().endswith("k"):
                    data["followers"] = int(float(raw[:-1]) * 1_000)
                elif raw.lower().endswith("m"):
                    data["followers"] = int(float(raw[:-1]) * 1_000_000)
                else:
                    data["followers"] = int(float(raw))
        except Exception:
            pass

        # Extract joined date
        try:
            m = re.search(r"Joined\s+([A-Za-z]{3,9}\s+\d{4})", page_text)
            if m:
                data["joined"] = m.group(1)
        except Exception:
            pass

        # Extract tweets
        try:
            for art in soup.find_all("article", {"data-testid": "tweet"})[:20]:
                tdiv = art.find("div", {"data-testid": "tweetText"})
                if tdiv:
                    txt = tdiv.get_text(" ", strip=True)
                    if txt:
                        data["tweets"].append(txt)

            if data["tweets"]:
                data["tweets"] = data["tweets"][:10]
        except Exception:
            pass

        # Validate: check for known non-existent / suspended account signals
        # before trusting any scraped data.  The old "/" check was dead code —
        # Twitter always injects the queried username into the page source even
        # for deleted/suspended accounts (og:url, __NEXT_DATA__, canonical tag).
        page_lower = (
            _html_lib.unescape(driver.page_source or "")
            .replace("\u2019", "'")
            .replace("\u2018", "'")
            .lower()
        )
        current_url = (driver.current_url or "").lower()

        NOT_FOUND_SIGNALS = [
            "this account doesn't exist",
            "this account has been suspended",
            "sorry, that page doesn't exist",
            "account suspended",
            "user not found",
            "page doesn't exist",
            "caution: this account is temporarily restricted",
        ]
        if any(signal in page_lower for signal in NOT_FOUND_SIGNALS):
            print(f"[!] Twitter: @{username} does not exist or is suspended.")
            data = {
                "display_name": None,
                "bio": None,
                "followers": None,
                "joined": None,
                "tweets": [],
            }

        # Redirected to /login, /i/flow, /explore etc. — X hid the profile behind
        # its login wall. We could NOT check, so report as skipped (not "not found").
        elif f"/{username.lower()}" not in current_url:
            print(f"[!] Twitter: redirected away from /{username} (login wall) — could not verify.")
            data = {
                "_skipped": True,
                "_reason": "X/Twitter login wall — profile could not be checked without login",
            }

        # No explicit not-found signal AND no data: page was JS-gated / blocked.
        elif not any(data.get(k) for k in ("display_name", "followers", "joined")):
            print(
                f"[!] Twitter: no profile data for @{username} (login wall / blocked) — could not verify."
            )
            data = {
                "_skipped": True,
                "_reason": "X/Twitter returned no profile data (login wall / anti-bot) — could not verify",
            }

        print("[*] Twitter scraping complete.")

    except Exception as e:
        print(f"[X] Twitter scraping error: {e}")
        data = {"_skipped": True, "_reason": f"Twitter browser automation failed: {str(e)[:120]}"}

    finally:
        if driver:
            try:
                driver.quit()
            except Exception:
                pass

    return data
