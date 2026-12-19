"""
modules/reverse_image/google_lens_module.py
Google Lens reverse image search via SerpApi.
Requires SERPAPI_API_KEY in config.ini [IMAGE_RECON] section.
For local files: image is temporarily hosted via litterbox.catbox.moe
(fallback: tmpfiles.org) to obtain a public URL, since SerpApi Google
Lens only accepts a URL parameter — direct file upload is not supported.
"""

from __future__ import annotations

import os
from typing import Callable

import requests

_SERPAPI_ENDPOINT = "https://serpapi.com/search"
_TIMEOUT = 30


def _is_key_set(key: str) -> bool:
    return bool(
        key
        and len(key) > 10
        and not key.lower().startswith("your_")
        and not key.upper().endswith("_HERE")
    )


def search_by_url(image_url: str, api_key: str, progress_cb: Callable | None = None) -> list[dict]:
    """
    Search Google Lens for image_url via SerpApi.
    Returns list of result dicts with keys: type, url, title, thumbnail, confidence.
    """
    if not _is_key_set(api_key):
        return [
            {
                "error": "SerpApi key not configured — set SERPAPI_API_KEY in config.ini",
                "_auth_error": True,
            }
        ]

    if progress_cb:
        progress_cb("[*] Google Lens: searching …")

    params = {
        "engine": "google_lens",
        "url": image_url,
        "api_key": api_key,
    }
    try:
        resp = requests.get(_SERPAPI_ENDPOINT, params=params, timeout=_TIMEOUT)
        resp.raise_for_status()
        data = resp.json()
    except requests.HTTPError as e:
        code = getattr(e.response, "status_code", 0)
        if code in (401, 403):
            return [
                {"error": f"Google Lens API auth failed (HTTP {code}): {e}", "_auth_error": True}
            ]
        return [{"error": f"Google Lens API request failed: {e}"}]
    except Exception as e:
        return [{"error": f"Google Lens API request failed: {e}"}]

    results = _parse_response(data)
    if progress_cb:
        progress_cb(f"[+] Google Lens: {len(results)} results.")
    return results


def _upload_temp(image_path: str) -> str:
    """Upload a local image to a free temporary host and return its public URL.
    Tries litterbox.catbox.moe first, falls back to tmpfiles.org.
    Returns empty string on failure.
    """
    # Primary: litterbox.catbox.moe — 1-hour anonymous upload, returns direct URL
    try:
        with open(image_path, "rb") as f:
            resp = requests.post(
                "https://litterbox.catbox.moe/resources/internals/api.php",
                data={"reqtype": "fileupload", "time": "1h"},
                files={"fileToUpload": f},
                timeout=_TIMEOUT,
            )
        resp.raise_for_status()
        url = resp.text.strip()
        if url.startswith("http"):
            return url
    except Exception:
        pass

    # Fallback: tmpfiles.org — converts path to direct download URL
    try:
        import json as _json

        with open(image_path, "rb") as f:
            resp = requests.post(
                "https://tmpfiles.org/api/v1/upload",
                files={"file": f},
                timeout=_TIMEOUT,
            )
        resp.raise_for_status()
        data = _json.loads(resp.text)
        raw = data.get("data", {}).get("url", "")
        # tmpfiles returns http://tmpfiles.org/<id>/file — convert to direct DL URL
        url = raw.replace("tmpfiles.org/", "tmpfiles.org/dl/") if raw else ""
        if url.startswith("http"):
            return url
    except Exception:
        pass

    return ""


def search_by_file(
    image_path: str, api_key: str, progress_cb: Callable | None = None
) -> list[dict]:
    """
    Search Google Lens for a local image file via SerpApi.
    SerpApi only accepts a public URL, so the file is temporarily hosted
    via litterbox.catbox.moe (fallback: tmpfiles.org) before searching.
    """
    if not _is_key_set(api_key):
        return [{"error": "SerpApi key not configured", "_auth_error": True}]

    if not os.path.isfile(image_path):
        return [{"error": f"File not found: {image_path}"}]

    if progress_cb:
        progress_cb("[*] Google Lens: uploading image to temporary host …")

    temp_url = _upload_temp(image_path)
    if not temp_url:
        return [
            {"error": "Google Lens: could not upload image to temporary host for URL-based search"}
        ]

    if progress_cb:
        progress_cb("[*] Google Lens: searching via temporary URL …")

    return search_by_url(temp_url, api_key, progress_cb)


def _parse_response(data: dict) -> list[dict]:
    """Parse SerpApi Google Lens JSON response into a flat result list."""
    results = []

    # Knowledge graph entity (highest confidence)
    kg = data.get("knowledge_graph") or {}
    if kg.get("title"):
        results.append(
            {
                "type": "knowledge_graph",
                "title": kg["title"],
                "description": kg.get("description", ""),
                "url": kg.get("website", kg.get("link", "")),
                "confidence": "high",
            }
        )

    # Visual matches — exact and near-duplicate pages
    for item in (data.get("visual_matches") or [])[:20]:
        results.append(
            {
                "type": "visual_match",
                "title": item.get("title", ""),
                "url": item.get("link", ""),
                "thumbnail": item.get("thumbnail", ""),
                "source": item.get("source", ""),
                "confidence": "medium",
            }
        )

    # Exact image matches
    for item in (data.get("exact_matches") or [])[:10]:
        results.append(
            {
                "type": "exact_match",
                "title": item.get("title", ""),
                "url": item.get("link", ""),
                "thumbnail": item.get("thumbnail", ""),
                "confidence": "high",
            }
        )

    # Web pages containing the image
    for item in (data.get("image_sources") or [])[:10]:
        results.append(
            {
                "type": "image_source",
                "title": item.get("title", ""),
                "url": item.get("link", ""),
                "confidence": "medium",
            }
        )

    # Related content / reverse image queries
    for item in (data.get("related_content") or [])[:5]:
        results.append(
            {
                "type": "related",
                "title": item.get("query", item.get("title", "")),
                "url": item.get("link", ""),
                "confidence": "low",
            }
        )

    return results


def reinit():
    """Called by the settings hot-reload system — no module-level API key to refresh."""
    pass
