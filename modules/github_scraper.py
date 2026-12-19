# modules/github_scraper.py

from datetime import datetime

import requests

try:
    from config.settings import GITHUB_TOKEN
except ImportError:
    GITHUB_TOKEN = None


def reinit():
    """Re-read GITHUB_TOKEN after hot reload."""
    global GITHUB_TOKEN
    from config.settings import GITHUB_TOKEN as _new

    GITHUB_TOKEN = _new


def _auth_headers() -> dict:
    if GITHUB_TOKEN:
        return {"Authorization": f"token {GITHUB_TOKEN}"}
    return {}


def scrape_github_user(username: str) -> dict:
    """
    Scrape a GitHub user's profile, recent repos, and public activity via the REST API.
    Returns {} if the user is genuinely not found.
    If the configured token is invalid, automatically retries anonymously
    (60 req/hour) and flags `_token_invalid` so the UI can warn.
    Returns {"_skipped": True, "_reason": ...} when GitHub could not be checked.
    """
    print(f"\n[+] Scraping GitHub user: {username}...")

    base_url = "https://api.github.com/users"
    headers = _auth_headers()
    scraped_data = {"profile": {}, "repos": [], "activity": []}
    token_invalid = False

    try:
        # 1. Profile
        r = requests.get(f"{base_url}/{username}", headers=headers, timeout=10)
        if r.status_code == 401 and headers:
            print("[!] GitHub: token rejected (HTTP 401) — retrying anonymously.")
            token_invalid = True
            headers = {}
            r = requests.get(f"{base_url}/{username}", headers=headers, timeout=10)
        if r.status_code == 200:
            print("[*] GitHub: found user profile.")
            data = r.json()
            scraped_data["profile"] = {
                "name": data.get("name"),
                "bio": data.get("bio"),
                "location": data.get("location"),
                "public_repos": data.get("public_repos"),
                "followers": data.get("followers"),
                "following": data.get("following"),
                "company": data.get("company"),
                "blog": data.get("blog"),
                "email": data.get("email"),
                "twitter_username": data.get("twitter_username"),
                "account_created": (
                    datetime.strptime(data["created_at"], "%Y-%m-%dT%H:%M:%SZ").strftime("%d-%m-%Y")
                    if data.get("created_at")
                    else None
                ),
                "html_url": data.get("html_url"),
            }
        elif r.status_code == 404:
            print(f"[!] GitHub: user '{username}' not found.")
            return {}
        elif r.status_code in (401, 403):
            print(f"[!] GitHub: HTTP {r.status_code} (rate limit or auth) — could not check.")
            return {
                "_skipped": True,
                "_reason": f"GitHub API refused the request (HTTP {r.status_code}, rate limit / token) — add a valid token",
            }
        else:
            print(f"[!] GitHub: unexpected status {r.status_code}.")
            return {"_skipped": True, "_reason": f"GitHub API returned HTTP {r.status_code}"}

        # 2. Recent repositories
        r2 = requests.get(
            f"{base_url}/{username}/repos",
            headers=headers,
            params={"sort": "pushed", "per_page": 10},
            timeout=10,
        )
        if r2.status_code == 200:
            for repo in r2.json():
                scraped_data["repos"].append(
                    {
                        "name": repo.get("name"),
                        "description": repo.get("description"),
                        "language": repo.get("language"),
                        "stars": repo.get("stargazers_count"),
                        "forks": repo.get("forks_count"),
                        "html_url": repo.get("html_url"),
                    }
                )

        # 3. Recent public events
        r3 = requests.get(
            f"{base_url}/{username}/events/public",
            headers=headers,
            params={"per_page": 10},
            timeout=10,
        )
        if r3.status_code == 200:
            for event in r3.json():
                repo_name = event.get("repo", {}).get("name", "")
                scraped_data["activity"].append(f"{event.get('type')} at {repo_name}")

    except requests.exceptions.RequestException as e:
        print(f"[X] GitHub network error: {e}")
        return {"_skipped": True, "_reason": f"GitHub network error: {str(e)[:100]}"}

    if token_invalid:
        scraped_data["_token_invalid"] = True
    print("[*] GitHub scraping complete.")
    return scraped_data
