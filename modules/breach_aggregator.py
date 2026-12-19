"""
Breach data aggregator.
Combines HIBP (Have I Been Pwned) with IntelX API for comprehensive breach checking.
"""

import time

import requests

try:
    from config.settings import HIBP_API_KEY, INTELX_API_KEY, REQUEST_TIMEOUT
except ImportError:
    HIBP_API_KEY = ""
    INTELX_API_KEY = ""
    REQUEST_TIMEOUT = 20


def reinit():
    """Re-read API keys after hot reload."""
    global HIBP_API_KEY, INTELX_API_KEY
    from config.settings import HIBP_API_KEY as _h
    from config.settings import INTELX_API_KEY as _i

    HIBP_API_KEY = _h
    INTELX_API_KEY = _i


def check_breaches(email: str) -> dict:
    """
    Check an email address against multiple breach databases.
    Returns {breaches: [...], pastes: [...], sources: [...]}
    """
    print(f"[+] Breach aggregator checking: {email}")

    result = {
        "email": email,
        "breaches": [],
        "pastes": [],
        "sources_checked": [],
        "sources_failed": {},
        "total_breaches": 0,
    }

    # ── HIBP Breaches ─────────────────────────────────────────────────────────
    if HIBP_API_KEY:
        try:
            hibp_breaches = _hibp_breaches(email)
            hibp_pastes = _hibp_pastes(email)
            if hibp_breaches is not None:
                result["breaches"].extend(hibp_breaches)
                if hibp_pastes is not None:
                    result["pastes"].extend(hibp_pastes)
                result["sources_checked"].append("HIBP")
            else:
                result["_hibp_auth_error"] = True
        except Exception as e:
            result["sources_failed"]["HIBP"] = str(e)
            print(f"[X] HIBP breach error: {e}")
    else:
        print("[!] HIBP API key not configured. Skipping HIBP check.")

    # ── IntelX ────────────────────────────────────────────────────────────────
    if INTELX_API_KEY:
        try:
            intelx_results = _intelx_search(email)
            if intelx_results is None:
                result["_intelx_auth_error"] = "auth_failed"
            elif intelx_results == "payment_required":
                result["_intelx_auth_error"] = "payment_required"
            else:
                result["breaches"].extend(intelx_results)
                result["sources_checked"].append("IntelX")
        except Exception as e:
            result["sources_failed"]["IntelX"] = str(e)
            print(f"[X] IntelX breach error: {e}")
    else:
        print("[!] IntelX API key not configured. Skipping IntelX check.")

    result["total_breaches"] = len(result["breaches"])
    print(
        f"[✓] Breach check: {result['total_breaches']} breaches found across {result['sources_checked']}"
    )
    return result


def _hibp_breaches(email: str) -> list[dict]:
    headers = {
        "hibp-api-key": HIBP_API_KEY,
        "User-Agent": "OSINT-Profiler/2.0",
    }
    try:
        r = requests.get(
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}",
            headers=headers,
            params={"truncateResponse": "false"},
            timeout=REQUEST_TIMEOUT,
        )
        if r.status_code == 404:
            return []
        r.raise_for_status()
        return [
            {
                "breach_name": b.get("Name"),
                "domain": b.get("Domain"),
                "breach_date": b.get("BreachDate"),
                "added_date": b.get("AddedDate"),
                "pwn_count": b.get("PwnCount"),
                "data_classes": b.get("DataClasses", []),
                "description": b.get("Description", "")[:300],
                "is_verified": b.get("IsVerified"),
                "source": "HIBP",
                "confidence": "high",
            }
            for b in r.json()
        ]
    except requests.RequestException as e:
        if (
            hasattr(e, "response")
            and e.response is not None
            and e.response.status_code in (401, 403)
        ):
            print(f"[X] HIBP auth error: {e}")
            return None  # Signal auth failure
        print(f"[X] HIBP breaches error: {e}")
        return []


def _hibp_pastes(email: str) -> list[dict]:
    headers = {
        "hibp-api-key": HIBP_API_KEY,
        "User-Agent": "OSINT-Profiler/2.0",
    }
    try:
        r = requests.get(
            f"https://haveibeenpwned.com/api/v3/pasteaccount/{email}",
            headers=headers,
            timeout=REQUEST_TIMEOUT,
        )
        if r.status_code == 404:
            return []
        r.raise_for_status()
        return [
            {
                "paste_source": p.get("Source"),
                "paste_id": p.get("Id"),
                "paste_title": p.get("Title"),
                "paste_date": p.get("Date"),
                "email_count": p.get("EmailCount"),
                "source": "HIBP-Pastes",
                "confidence": "high",
                "url": f"https://pastebin.com/{p.get('Id')}"
                if p.get("Source") == "Pastebin"
                else None,
            }
            for p in r.json()
        ]
    except requests.RequestException as e:
        if (
            hasattr(e, "response")
            and e.response is not None
            and e.response.status_code in (401, 403)
        ):
            print(f"[X] HIBP pastes auth error: {e}")
            return None
        print(f"[X] HIBP pastes error: {e}")
        return []


def _intelx_search(email: str) -> list[dict]:
    """Search IntelX for email mentions."""
    print(f"[+] IntelX: searching for '{email}'...")
    search_url = "https://free.intelx.io/intelligent/search"
    headers = {"x-key": INTELX_API_KEY, "Content-Type": "application/json"}
    payload = {
        "term": email,
        "buckets": [],
        "lookuplevel": 0,
        "maxresults": 20,
        "timeout": 10,
        "datefrom": "",
        "dateto": "",
        "sort": 4,
        "media": 0,
        "terminate": [],
    }
    try:
        r = requests.post(search_url, headers=headers, json=payload, timeout=REQUEST_TIMEOUT)
        if r.status_code == 402:
            print(
                "[X] IntelX payment error: HTTP 402 (Payment Required — free tier no longer available)"
            )
            return "payment_required"
        if r.status_code in (401, 403):
            print(f"[X] IntelX auth error: HTTP {r.status_code}")
            return None  # Signal auth failure
        r.raise_for_status()
        data = r.json()
        if not isinstance(data, dict):
            print("[X] IntelX: unexpected response format")
            return []
        sid = data.get("id")
        if not sid:
            print("[!] IntelX: no search ID returned")
            return []

        time.sleep(2)
        results_r = requests.get(
            f"https://free.intelx.io/intelligent/search/result?id={sid}&limit=20",
            headers=headers,
            timeout=REQUEST_TIMEOUT,
        )
        if results_r.status_code == 402:
            print(
                "[X] IntelX payment error: HTTP 402 (Payment Required — free tier no longer available)"
            )
            return "payment_required"
        if results_r.status_code in (401, 403):
            print(f"[X] IntelX results auth error: HTTP {results_r.status_code}")
            return None
        if results_r.status_code == 404:
            print("[!] IntelX: no records found for search ID")
            return []
        results_r.raise_for_status()
        result_data = results_r.json()
        if not isinstance(result_data, dict):
            print("[X] IntelX: unexpected results format")
            return []
        records = result_data.get("records") or []
        print(f"[✓] IntelX: {len(records)} records found")
        return [
            {
                "breach_name": rec.get("name", "IntelX Record"),
                "added_date": rec.get("date"),
                "bucket": rec.get("bucket"),
                "source": "IntelX",
                "confidence": "medium",
            }
            for rec in records
        ]
    except requests.RequestException as e:
        if hasattr(e, "response") and e.response is not None:
            if e.response.status_code == 402:
                print(
                    "[X] IntelX payment error: HTTP 402 (Payment Required — free tier no longer available)"
                )
                return "payment_required"
            if e.response.status_code in (401, 403):
                print(f"[X] IntelX auth error: {e}")
                return None  # Signal auth failure
        raise  # propagate all other HTTP errors (e.g. 400) so caller records them
    except Exception as e:
        raise  # propagate unexpected errors so caller records them
