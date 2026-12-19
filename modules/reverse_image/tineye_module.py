"""
modules/reverse_image/tineye_module.py
TinEye reverse image search.
- If TINEYE_API_KEY is configured: uses TinEye MatchEngine REST API.
- Otherwise: returns browser-open URL as a Finding (always works, free).
TinEye has 78.7B+ images indexed — best for exact/near-duplicate matching.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import time
import urllib.parse
import uuid
from typing import Callable

import requests

_TINEYE_API_BASE = "https://api.tineye.com/rest"
_TINEYE_SEARCH = f"{_TINEYE_API_BASE}/search/"
_TIMEOUT = 30


def _tineye_sign(
    api_key: str, api_secret: str, method: str, request_url: str, params: dict
) -> dict:
    """Build HMAC-SHA256 signed parameters for TinEye MatchEngine API.
    TinEye requires: nonce + date + signature on every request.
    See: https://services.tineye.com/developers/matchengine/authentication
    """
    nonce = uuid.uuid4().hex
    date_epoch = int(time.time())

    # Canonical query string: sorted key=value pairs joined with &
    sorted_params = sorted({**params, "nonce": nonce, "date": date_epoch}.items())
    query_str = urllib.parse.urlencode(sorted_params)

    # String to sign: METHOD + nonce + date + path + query_string
    path = urllib.parse.urlparse(request_url).path
    message = f"{method.upper()}\n{nonce}\n{date_epoch}\n{path}\n{query_str}"

    sig = hmac.new(
        api_secret.encode("utf-8"),
        message.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    return {**params, "nonce": nonce, "date": date_epoch, "api_key": api_key, "api_sig": sig}


def _is_key_set(key: str) -> bool:
    return bool(key and len(key) > 10 and not key.lower().startswith("your_"))


def search_by_url(
    image_url: str,
    api_key: str = "",
    progress_cb: Callable | None = None,
) -> list[dict]:
    """
    Search TinEye for image_url.
    Uses API if api_key is set, else returns browser fallback link.
    """
    if _is_key_set(api_key):
        return _api_search_url(image_url, api_key, progress_cb)
    else:
        enc = urllib.parse.quote(image_url, safe="")
        browser_url = f"https://tineye.com/search/?url={enc}"
        return [
            {
                "type": "browser_link",
                "url": browser_url,
                "title": "Open TinEye reverse search in browser",
                "confidence": "low",
                "note": "No TinEye API key configured — click the link to search manually.",
            }
        ]


def search_by_file(
    image_path: str,
    api_key: str = "",
    progress_cb: Callable | None = None,
) -> list[dict]:
    """
    Upload local image to TinEye.
    Uses API if api_key is set, else returns browser upload page link.
    """
    if _is_key_set(api_key):
        return _api_search_file(image_path, api_key, progress_cb)
    else:
        return [
            {
                "type": "browser_link",
                "url": "https://tineye.com/",
                "title": "Open TinEye and upload your image",
                "confidence": "low",
                "note": "No TinEye API key configured — drag-drop your image on tineye.com.",
            }
        ]


def _split_key(api_key: str) -> tuple[str, str]:
    """Split a 'public_key:private_key' or plain API key into (pub, priv).
    TinEye MatchEngine keys are issued as a colon-separated pair.
    If no colon, treat the whole string as public key with empty secret
    (falls back to basic auth for legacy single-key plans).
    """
    if ":" in api_key:
        pub, priv = api_key.split(":", 1)
        return pub.strip(), priv.strip()
    return api_key.strip(), ""


def _api_search_url(image_url: str, api_key: str, progress_cb: Callable | None) -> list[dict]:
    if progress_cb:
        progress_cb("[*] TinEye: searching by URL …")
    pub, priv = _split_key(api_key)
    try:
        if priv:
            # HMAC-SHA256 signed request (MatchEngine / commercial API)
            signed = _tineye_sign(pub, priv, "GET", _TINEYE_SEARCH, {"url": image_url})
            resp = requests.get(_TINEYE_SEARCH, params=signed, timeout=_TIMEOUT)
        else:
            # Fallback: HTTP Basic auth (some legacy/sandbox plans)
            resp = requests.get(
                _TINEYE_SEARCH,
                params={"url": image_url},
                auth=(pub, ""),
                timeout=_TIMEOUT,
            )
        resp.raise_for_status()
        return _parse(resp.json(), progress_cb)
    except requests.HTTPError as e:
        code = getattr(e.response, "status_code", 0)
        if code in (401, 403):
            return [{"error": f"TinEye API auth failed (HTTP {code}): {e}", "_auth_error": True}]
        return [{"error": f"TinEye API HTTP error: {e}"}]
    except Exception as e:
        return [{"error": f"TinEye API failed: {e}"}]


def _api_search_file(image_path: str, api_key: str, progress_cb: Callable | None) -> list[dict]:
    if not os.path.isfile(image_path):
        return [{"error": f"File not found: {image_path}"}]
    if progress_cb:
        progress_cb("[*] TinEye: uploading image …")
    pub, priv = _split_key(api_key)
    try:
        if priv:
            # HMAC-SHA256 signed request
            signed = _tineye_sign(pub, priv, "POST", _TINEYE_SEARCH, {})
            with open(image_path, "rb") as f:
                resp = requests.post(
                    _TINEYE_SEARCH,
                    params=signed,
                    files={"image": (os.path.basename(image_path), f, "image/jpeg")},
                    timeout=_TIMEOUT,
                )
        else:
            # Fallback: HTTP Basic auth
            with open(image_path, "rb") as f:
                resp = requests.post(
                    _TINEYE_SEARCH,
                    files={"image": (os.path.basename(image_path), f, "image/jpeg")},
                    auth=(pub, ""),
                    timeout=_TIMEOUT,
                )
        resp.raise_for_status()
        return _parse(resp.json(), progress_cb)
    except requests.HTTPError as e:
        code = getattr(e.response, "status_code", 0)
        if code in (401, 403):
            return [{"error": f"TinEye API auth failed (HTTP {code}): {e}", "_auth_error": True}]
        return [{"error": f"TinEye API HTTP error: {e}"}]
    except Exception as e:
        return [{"error": f"TinEye file upload failed: {e}"}]


def _parse(data: dict, progress_cb: Callable | None) -> list[dict]:
    """Parse TinEye MatchEngine API JSON response."""
    results_data = data.get("results", {})
    total = results_data.get("total", 0)
    matches = results_data.get("matches", [])

    output = []
    for match in matches[:20]:
        domain = match.get("domain", "")
        backlink = (match.get("backlinks") or [{}])[0]
        url = backlink.get("url", "")
        crawl_dt = match.get("crawl_date", "")
        score = match.get("score", 0)

        output.append(
            {
                "type": "tineye_match",
                "domain": domain,
                "url": url,
                "score": score,
                "crawl_date": crawl_dt,
                "confidence": "high" if score >= 90 else "medium",
            }
        )

    if not output and total > 0:
        output.append(
            {
                "type": "tineye_summary",
                "value": f"TinEye found {total} matches but returned no URLs.",
                "confidence": "medium",
            }
        )
    elif total == 0:
        output.append(
            {
                "type": "tineye_summary",
                "value": "No matches found on TinEye.",
                "confidence": "low",
            }
        )

    if progress_cb:
        progress_cb(f"[+] TinEye: {len(output)} results ({total} total matches).")

    return output


def reinit():
    pass
