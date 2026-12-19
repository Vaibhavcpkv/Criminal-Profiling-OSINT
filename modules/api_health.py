"""
Live & static health checker for all OSINT Profiler API keys, session cookies,
and local engines. Never exposes raw secret values in its returned payloads.
"""

from __future__ import annotations

import configparser
import json
import os
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Callable

import requests

from config import settings as _settings

_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)

_PLACEHOLDER_RE = re.compile(r"(your[_-]|_here$|placeholder|changeme|^xxx+$)", re.I)


def _is_set(val: str | None) -> bool:
    s = (val or "").strip()
    return bool(s) and not _PLACEHOLDER_RE.search(s)


def _mask(val: str | None) -> str:
    s = (val or "").strip()
    if not _is_set(s):
        return "Not configured"
    if len(s) <= 8:
        return "Configured"
    return f"Configured (•••{s[-4:]})"


def _read_cfg() -> configparser.ConfigParser:
    cp = configparser.ConfigParser()
    cfg_path = _settings.BASE_DIR / "config.ini"
    if cfg_path.exists():
        cp.read(cfg_path, encoding="utf-8")
    return cp


# ── Service definitions ──────────────────────────────────────────────────────

SERVICE_DEFS: list[dict] = [
    {
        "id": "sherlock",
        "name": "Sherlock (400+ Sites)",
        "category": "Core Scanners",
        "section": "SETTINGS",
        "key": "ENABLE_SHERLOCK",
        "no_key": True,
        "fix_guide": "Built into the local Python environment (sherlock.exe). No API key needed.",
    },
    {
        "id": "github",
        "name": "GitHub REST API",
        "category": "Social & Developer",
        "section": "GITHUB_API",
        "key": "TOKEN",
        "fix_guide": "GitHub → Settings → Developer settings → Personal access tokens (classic) → Generate new token (no scopes needed for public OSINT). Without a token, anonymous fallback runs at 60 req/hr.",
    },
    {
        "id": "reddit",
        "name": "Reddit OAuth API",
        "category": "Social & Developer",
        "section": "REDDIT_API",
        "key": "CLIENT_ID",
        "fix_guide": "Steps: Open reddit.com/prefs/apps → create a 'script' app → copy your Client ID (click 'Update Key' below) and put Client Secret in config.ini.",
    },
    {
        "id": "instagram",
        "name": "Instagram Session",
        "category": "Social & Developer",
        "section": "INSTAGRAM_API",
        "key": "USERNAME",
        "fix_guide": "Use a spare/burner Instagram account (not your personal one). Click 'Sign In' below to save a fresh session right here.",
    },
    {
        "id": "linkedin",
        "name": "LinkedIn Session (li_at)",
        "category": "Social & Developer",
        "section": "LINKEDIN_API",
        "key": "SESSION_COOKIE",
        "fix_guide": "Steps: Log in to linkedin.com in Chrome/Edge → press F12 → Application → Cookies → https://www.linkedin.com → copy 'li_at' → click 'Update Key' below.",
    },
    {
        "id": "twitter",
        "name": "X / Twitter",
        "category": "Social & Developer",
        "section": "TWITTER_API",
        "key": "BEARER_TOKEN",
        "fix_guide": "Works out-of-the-box via key-free public syndication (fxtwitter). Adding an official X Bearer Token is completely optional.",
    },
    {
        "id": "intelx",
        "name": "Intelligence X (Breaches & Pastes)",
        "category": "Threat & Breach",
        "section": "API_KEYS",
        "key": "INTELX_API_KEY",
        "fix_guide": "intelx.io → Account → Developer / API → copy your API key (free tier uses free.intelx.io).",
    },
    {
        "id": "hibp",
        "name": "Have I Been Pwned (HIBP)",
        "category": "Threat & Breach",
        "section": "API_KEYS",
        "key": "HIBP_API_KEY",
        "fix_guide": "Optional paid key (~$4.50/mo) at haveibeenpwned.com/API/Key for authoritative email breach lookups.",
    },
    {
        "id": "emailrep",
        "name": "EmailRep.io",
        "category": "Threat & Breach",
        "section": "API_KEYS",
        "key": "EMAILREP_API_KEY",
        "fix_guide": "Optional key from emailrep.io for higher email reputation rate limits.",
    },
    {
        "id": "ipinfo",
        "name": "ipinfo.io (IP Geolocation & ASN)",
        "category": "Network & Phone",
        "section": "API_KEYS",
        "key": "IPINFO_TOKEN",
        "fix_guide": "Free 50k/month token from ipinfo.io/signup.",
    },
    {
        "id": "shodan",
        "name": "Shodan (Ports & CVEs)",
        "category": "Network & Phone",
        "section": "API_KEYS",
        "key": "SHODAN_API_KEY",
        "fix_guide": "account.shodan.io → copy API Key. Note: free accounts have 0 query credits for search endpoints.",
    },
    {
        "id": "abuseipdb",
        "name": "AbuseIPDB",
        "category": "Network & Phone",
        "section": "API_KEYS",
        "key": "ABUSEIPDB_API_KEY",
        "fix_guide": "Optional free key (1,000 checks/day) at abuseipdb.com/account/api.",
    },
    {
        "id": "numverify",
        "name": "Numverify / IPQS (Phone Carrier)",
        "category": "Network & Phone",
        "section": "API_KEYS",
        "key": "NUMVERIFY_API_KEY",
        "fix_guide": "Optional carrier-lookup key from numverify.com (paste via 'Update Key' below) or IPQS in config.ini. Offline phone parsing already works without keys.",
    },
    {
        "id": "serpapi",
        "name": "SerpAPI (Google Lens / Reverse Image)",
        "category": "Image Recon",
        "section": "IMAGE_RECON",
        "key": "SERPAPI_API_KEY",
        "fix_guide": "Free 100–250 searches/month key at serpapi.com/manage-api-key.",
    },
    {
        "id": "google_vision",
        "name": "Google Cloud Vision",
        "category": "Image Recon",
        "section": "IMAGE_RECON",
        "key": "GOOGLE_VISION_CREDENTIALS_PATH",
        "fix_guide": "Place your GCP Vision service-account JSON file in the project root (auto-detected) and enable billing in Google Cloud Console (first 1,000/mo free). Optional if using SerpAPI.",
    },
    {
        "id": "direct_platforms",
        "name": "Telegram · Discord · Twitch · Pinterest · Snapchat",
        "category": "Core Scanners",
        "section": "SETTINGS",
        "key": "ENABLE_TELEGRAM",
        "no_key": True,
        "fix_guide": "Public web/API endpoints — work out of the box with no API keys or logins.",
    },
]


def _instaloader_session_dir() -> Path:
    """Return Instaloader's session directory across Windows, Linux, and macOS."""
    if os.name == "nt":
        return Path.home() / "AppData" / "Local" / "Instaloader"
    return Path.home() / ".config" / "instaloader"


def get_static_health() -> list[dict]:
    """Instant (<5 ms) configuration check without making network requests."""
    _settings.reload_settings()
    cp = _read_cfg()
    items: list[dict] = []

    for d in SERVICE_DEFS:
        sid = d["id"]
        if d.get("no_key"):
            if sid == "sherlock":
                from modules.sherlock.sherlock_service import is_sherlock_available

                ok = is_sherlock_available()
                items.append(
                    {
                        **d,
                        "configured": ok,
                        "masked": "Built-in" if ok else "Missing engine",
                        "status": "ok" if ok else "expired",
                        "summary": "Ready — scans 400+ websites locally with no API key required"
                        if ok
                        else "Sherlock engine not found — reinstall requirements.txt",
                    }
                )
            else:
                items.append(
                    {
                        **d,
                        "configured": True,
                        "masked": "No key required",
                        "status": "ok",
                        "summary": "Ready — Telegram, Discord, Twitch, Pinterest & Snapchat work without any API keys",
                    }
                )
            continue

        if sid == "google_vision":
            resolved = _settings.GOOGLE_VISION_CREDENTIALS_PATH
            exists = bool(resolved) and Path(resolved).exists()
            items.append(
                {
                    **d,
                    "configured": exists,
                    "masked": Path(resolved).name if exists else "Not configured",
                    "status": "warning" if exists else "missing",
                    "summary": f"Key file found ({Path(resolved).name}) — click 'Run Live Health Check' to verify billing & access"
                    if exists
                    else "No service-account JSON found",
                }
            )
            continue

        raw = cp.get(d["section"], d["key"], fallback="").strip()
        is_cfg = _is_set(raw)
        if sid == "twitter":
            items.append(
                {
                    **d,
                    "configured": True,
                    "masked": _mask(raw) if is_cfg else "Key-free mode",
                    "status": "ok",
                    "summary": "Ready — key-free X/Twitter lookup (click Run Live Check to verify)",
                }
            )
            continue
        if sid == "instagram":
            sess_dir = _instaloader_session_dir()
            sess_files = list(sess_dir.glob("session-*")) if sess_dir.exists() else []
            has_any = is_cfg or bool(sess_files)
            label = (
                f"@{raw}"
                if is_cfg
                else (
                    sess_files[0].name.replace("session-", "@") if sess_files else "Not logged in"
                )
            )
            items.append(
                {
                    **d,
                    "configured": has_any,
                    "masked": label,
                    "status": "warning" if has_any else "missing",
                    "summary": f"Session file present ({label}) — click 'Run Live Health Check' to verify login"
                    if has_any
                    else "Not logged in — click 'Sign In' below with a spare account",
                }
            )
            continue

        if sid == "numverify":
            raw2 = cp.get("API_KEYS", "IPQS_API_KEY", fallback="").strip()
            both = _is_set(raw) or _is_set(raw2)
            items.append(
                {
                    **d,
                    "configured": both,
                    "masked": _mask(raw if _is_set(raw) else raw2),
                    "status": "warning" if both else "missing",
                    "summary": "Configured — click 'Run Live Health Check' to verify"
                    if both
                    else "Optional — offline phone parsing already works",
                }
            )
            continue

        items.append(
            {
                **d,
                "configured": is_cfg,
                "masked": _mask(raw),
                "status": "warning" if is_cfg else "missing",
                "summary": "Configured — click 'Run Live Health Check' to verify"
                if is_cfg
                else "Not configured",
            }
        )

    return items


# ── Live probes ──────────────────────────────────────────────────────────────


def _probe_one(item: dict, cp: configparser.ConfigParser) -> dict:
    sid = item["id"]
    out = dict(item)

    def g(s, k):
        return cp.get(s, k, fallback="").strip()

    try:
        if sid in ("sherlock", "direct_platforms"):
            return out

        if sid == "github":
            tok = g("GITHUB_API", "TOKEN")
            if not _is_set(tok):
                r_anon = requests.get("https://api.github.com/rate_limit", timeout=8)
                rem = (
                    r_anon.json().get("rate", {}).get("remaining", "?")
                    if r_anon.status_code == 200
                    else "?"
                )
                out.update(
                    status="warning",
                    summary=f"No token — anonymous mode active ({rem}/60 req left this hour)",
                )
                return out
            r = requests.get(
                "https://api.github.com/user", headers={"Authorization": f"token {tok}"}, timeout=8
            )
            if r.status_code == 200:
                login = r.json().get("login", "authenticated")
                out.update(status="ok", summary=f"Valid token (@{login}, 5,000 req/hr)")
            else:
                out.update(
                    status="expired",
                    summary=f"Saved token expired (HTTP {r.status_code}). Scans still work at 60/hr; paste a fresh token below for 5,000/hr.",
                )
            return out

        if sid == "reddit":
            cid, sec = g("REDDIT_API", "CLIENT_ID"), g("REDDIT_API", "CLIENT_SECRET")
            ua = g("REDDIT_API", "USER_AGENT") or "OSINT-Profiler/2.0"
            if not (_is_set(cid) and _is_set(sec)):
                out.update(status="missing", summary="Reddit Client ID / Secret not configured")
                return out
            r = requests.post(
                "https://www.reddit.com/api/v1/access_token",
                auth=(cid, sec),
                data={"grant_type": "client_credentials"},
                headers={"User-Agent": ua},
                timeout=10,
            )
            if r.status_code == 200 and "access_token" in r.text:
                out.update(status="ok", summary="OAuth token verified — Reddit API working")
            else:
                out.update(
                    status="expired",
                    summary=f"OAuth failed (HTTP {r.status_code}) — check Client ID & Secret",
                )
            return out

        if sid == "instagram":
            user = g("INSTAGRAM_API", "USERNAME")
            sess_dir = _instaloader_session_dir()
            sess_files = list(sess_dir.glob("session-*")) if sess_dir.exists() else []
            target_user = (
                user
                if _is_set(user)
                else (sess_files[0].name.replace("session-", "") if sess_files else "")
            )
            if not target_user:
                out.update(
                    status="missing", summary="Not logged in — scans will mark Instagram as Skipped"
                )
                return out
            try:
                import instaloader

                L = instaloader.Instaloader(quiet=True)
                L.load_session_from_file(target_user)
                who = L.test_login()
                if who:
                    out.update(status="ok", summary=f"Active session verified as @{who}")
                else:
                    out.update(
                        status="expired",
                        summary=f"Logged out for @{target_user}. Click 'Sign In' below with a spare account to restore Instagram scans.",
                    )
            except FileNotFoundError:
                out.update(status="missing", summary=f"No saved session file for @{target_user}")
            except Exception as e:
                out.update(status="expired", summary=f"Session check failed: {str(e)[:90]}")
            return out

        if sid == "linkedin":
            cookie = g("LINKEDIN_API", "SESSION_COOKIE")
            if not _is_set(cookie):
                out.update(
                    status="missing",
                    summary="No li_at cookie — LinkedIn authwall blocks unauthenticated lookups",
                )
                return out
            from modules.linkedin_scraper import check_cookie_valid

            valid = check_cookie_valid(cookie, timeout=10)
            if valid is True:
                out.update(status="ok", summary="li_at session cookie is active and authenticated")
            elif valid is False:
                out.update(
                    status="expired",
                    summary="Saved li_at cookie has expired. Copy a fresh 'li_at' cookie from Chrome/Edge and click 'Update Key' below.",
                )
            else:
                out.update(status="warning", summary="Could not reach LinkedIn to verify cookie")
            return out

        if sid == "twitter":
            bt = g("TWITTER_API", "BEARER_TOKEN")
            if _is_set(bt):
                r = requests.get(
                    "https://api.twitter.com/2/users/by/username/twitter",
                    headers={"Authorization": f"Bearer {bt}"},
                    timeout=8,
                )
                if r.status_code == 200:
                    out.update(status="ok", summary="Official X API v2 Bearer Token active")
                    return out
            last_err = ""
            for endpoint, label in (
                ("https://api.fxtwitter.com/jack", "fxtwitter"),
                ("https://api.vxtwitter.com/jack", "vxtwitter"),
            ):
                try:
                    r2 = requests.get(
                        endpoint,
                        headers={"User-Agent": "OSINT-Profiler/2.1"},
                        timeout=12,
                    )
                    if r2.status_code == 200:
                        out.update(
                            status="ok",
                            summary=f"Working — fast key-free X/Twitter lookup via {label}. No API key needed.",
                        )
                        return out
                    last_err = f"HTTP {r2.status_code} ({label})"
                except Exception as exc:
                    last_err = f"{type(exc).__name__} ({label})"
            out.update(
                status="warning",
                summary=f"Public X mirrors temporarily unreachable ({last_err}) — check internet/firewall or add an X Bearer Token.",
            )
            return out

        if sid == "intelx":
            key = g("API_KEYS", "INTELX_API_KEY")
            if not _is_set(key):
                out.update(
                    status="missing", summary="Not configured — breach & paste lookups limited"
                )
                return out
            for host, tier in (("2.intelx.io", "Paid/Full"), ("free.intelx.io", "Free tier")):
                r = requests.get(
                    f"https://{host}/authenticate/info", headers={"x-key": key}, timeout=8
                )
                if r.status_code == 200:
                    out.update(
                        status="ok",
                        summary=f"Working on {host} ({tier}) — checks breaches & paste leaks",
                    )
                    return out
            out.update(
                status="expired", summary="Key rejected by both 2.intelx.io and free.intelx.io"
            )
            return out

        if sid == "ipinfo":
            tok = g("API_KEYS", "IPINFO_TOKEN")
            if not _is_set(tok):
                out.update(
                    status="warning",
                    summary="No token — using rate-limited anonymous ipinfo lookups",
                )
                return out
            r = requests.get(f"https://ipinfo.io/8.8.8.8?token={tok}", timeout=8)
            if r.status_code == 200:
                out.update(status="ok", summary="Token active — IP geolocation & ASN ready")
            else:
                out.update(status="expired", summary=f"Token rejected (HTTP {r.status_code})")
            return out

        if sid == "shodan":
            key = g("API_KEYS", "SHODAN_API_KEY")
            if not _is_set(key):
                out.update(status="missing", summary="Not configured")
                return out
            r = requests.get(f"https://api.shodan.io/api-info?key={key}", timeout=8)
            if r.status_code == 200:
                info = r.json()
                q = info.get("query_credits", 0)
                plan = info.get("plan", "oss")
                if q and int(q) > 0:
                    out.update(
                        status="ok", summary=f"Working ({plan} plan, {q} search credits remaining)"
                    )
                else:
                    out.update(
                        status="warning",
                        summary="Key is valid (Free plan). Basic IP lookups work, but advanced search filters require a paid Shodan plan — no action needed.",
                    )
            else:
                out.update(status="expired", summary=f"Key rejected (HTTP {r.status_code})")
            return out

        if sid == "serpapi":
            key = g("IMAGE_RECON", "SERPAPI_API_KEY")
            if not _is_set(key):
                out.update(
                    status="missing",
                    summary="Not configured — Google Lens reverse image search disabled",
                )
                return out
            r = requests.get(f"https://serpapi.com/account?api_key={key}", timeout=8)
            if r.status_code == 200:
                j = r.json()
                left = j.get("total_searches_left", "?")
                plan = j.get("plan_name", "Active")
                st = "ok" if (isinstance(left, int) and left > 0) else "warning"
                out.update(status=st, summary=f"{plan} — {left} searches remaining")
            else:
                out.update(status="expired", summary=f"Key rejected (HTTP {r.status_code})")
            return out

        if sid == "google_vision":
            resolved = _settings.GOOGLE_VISION_CREDENTIALS_PATH
            if not resolved or not Path(resolved).exists():
                out.update(status="missing", summary="No service-account JSON file found")
                return out
            try:
                data = json.loads(Path(resolved).read_text(encoding="utf-8"))
                proj = data.get("project_id", "unknown-project")
                if data.get("type") != "service_account" or not data.get("private_key"):
                    out.update(
                        status="expired", summary="JSON file is not a valid GCP service_account key"
                    )
                    return out
                # Perform a real tiny 8x8 PNG Vision API call so billing/API-disabled 403s are caught honestly
                import io

                from google.cloud import vision
                from google.oauth2 import service_account
                from PIL import Image

                creds = service_account.Credentials.from_service_account_file(resolved)
                client = vision.ImageAnnotatorClient(credentials=creds)
                buf = io.BytesIO()
                Image.new("RGB", (8, 8), (120, 140, 160)).save(buf, format="PNG")
                resp = client.label_detection(
                    image=vision.Image(content=buf.getvalue()), timeout=10
                )
                if resp.error.message:
                    out.update(
                        status="expired", summary=f"GCP Vision error: {resp.error.message[:110]}"
                    )
                else:
                    out.update(
                        status="ok", summary=f"Live API verified ({proj}) — ready for Image Recon"
                    )
            except Exception as e:
                err = str(e)
                if "billing" in err.lower():
                    out.update(
                        status="expired",
                        summary="Key file is valid, but Google Cloud billing is disabled (HTTP 403). Enable billing in GCP Console (1,000 free/mo) — or skip, SerpAPI & local forensics already work.",
                    )
                elif "403" in err or "permission" in err.lower():
                    out.update(
                        status="expired", summary=f"GCP Vision 403 Permission Denied: {err[:100]}"
                    )
                else:
                    out.update(status="warning", summary=f"Vision probe error: {err[:100]}")
            return out

        if sid == "hibp":
            key = g("API_KEYS", "HIBP_API_KEY")
            if not _is_set(key):
                out.update(
                    status="missing",
                    summary="Optional paid key not set (IntelX still checks breaches)",
                )
                return out
            r = requests.get(
                "https://haveibeenpwned.com/api/v3/breachedaccount/test%40example.com?truncateResponse=true",
                headers={"hibp-api-key": key, "user-agent": "OSINT-Profiler"},
                timeout=8,
            )
            if r.status_code in (200, 404):
                out.update(status="ok", summary="HIBP v3 key active")
            else:
                out.update(status="expired", summary=f"HIBP returned HTTP {r.status_code}")
            return out

        if sid == "abuseipdb":
            key = g("API_KEYS", "ABUSEIPDB_API_KEY")
            if not _is_set(key):
                out.update(status="missing", summary="Optional — not configured")
                return out
            r = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": "8.8.8.8", "maxAgeInDays": 30},
                headers={"Key": key, "Accept": "application/json"},
                timeout=8,
            )
            out.update(
                status="ok" if r.status_code == 200 else "expired",
                summary="AbuseIPDB key active" if r.status_code == 200 else f"HTTP {r.status_code}",
            )
            return out

        # Remaining optional keys (emailrep, numverify)
        if not out.get("configured"):
            out.update(status="missing", summary="Optional — not configured")
        else:
            out.update(status="ok", summary="Key configured in config.ini")
        return out

    except requests.RequestException as e:
        out.update(status="warning", summary=f"Network timeout/error during check: {str(e)[:75]}")
        return out
    except Exception as e:
        out.update(status="warning", summary=f"Check error: {str(e)[:80]}")
        return out


def login_instagram_session(username: str, password: str, totp_code: str = "") -> dict:
    """Authenticate an Instagram session via Instaloader and persist it to disk + config.ini."""
    u = (username or "").strip().lstrip("@")
    if not u or not password:
        return {"ok": False, "error": "Enter both Instagram username and password."}
    try:
        import instaloader

        L = instaloader.Instaloader(
            download_pictures=False,
            download_videos=False,
            download_video_thumbnails=False,
            download_geotags=False,
            download_comments=False,
            save_metadata=False,
            quiet=True,
        )
        try:
            L.login(u, password)
        except instaloader.exceptions.TwoFactorAuthRequiredException:
            if not (totp_code or "").strip():
                return {
                    "ok": False,
                    "needs_2fa": True,
                    "error": "Instagram 2FA code required — enter the 6-digit code and click Sign In again.",
                }
            L.two_factor_login(totp_code.strip())
        L.save_session_to_file(u)
        cfg_path = _settings.BASE_DIR / "config.ini"
        cp = configparser.ConfigParser()
        if cfg_path.exists():
            cp.read(cfg_path, encoding="utf-8")
        if not cp.has_section("INSTAGRAM_API"):
            cp.add_section("INSTAGRAM_API")
        cp.set("INSTAGRAM_API", "USERNAME", u)
        with open(cfg_path, "w", encoding="utf-8") as f:
            cp.write(f)
        _settings.reload_settings()
        return {"ok": True, "message": f"Instagram session saved for @{u}."}
    except Exception as e:
        return {"ok": False, "error": f"Instagram login failed: {str(e)[:150]}"}


def run_live_health_check(on_item_done: Callable[[dict], None] | None = None) -> list[dict]:
    """Run live health probes concurrently (~2–4s total) and return ordered service dicts."""
    base = get_static_health()
    cp = _read_cfg()
    results_by_id: dict[str, dict] = {}

    with ThreadPoolExecutor(max_workers=8) as pool:
        futs = {pool.submit(_probe_one, item, cp): item["id"] for item in base}
        for fut in as_completed(futs):
            res = fut.result()
            results_by_id[res["id"]] = res
            if on_item_done:
                try:
                    on_item_done(res)
                except Exception:
                    pass

    return [results_by_id.get(item["id"], item) for item in base]
