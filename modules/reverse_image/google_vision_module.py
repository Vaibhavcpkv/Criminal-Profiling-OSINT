"""
modules/reverse_image/google_vision_module.py
Google Cloud Vision API — web detection, face detection, landmark detection,
object localisation, label detection.
Requires GOOGLE_VISION_CREDENTIALS_PATH (JSON key file) in config.ini.
Free tier: 1,000 units/month per feature type.
"""

from __future__ import annotations

import base64
import os
from typing import Callable

import requests

_VISION_ENDPOINT = "https://vision.googleapis.com/v1/images:annotate"
_TIMEOUT = 30


def _is_path_set(path: str) -> bool:
    return bool(path and os.path.isfile(path))


def _get_api_key_from_env() -> str:
    """Fallback: use GOOGLE_API_KEY env var for simple key-based auth."""
    return os.getenv("GOOGLE_VISION_API_KEY", "")


def _encode_image(image_path: str) -> str:
    """Base64-encode image file for Vision API payload."""
    with open(image_path, "rb") as f:
        return base64.b64encode(f.read()).decode("utf-8")


def _call_vision_api(payload: dict, creds_path: str) -> dict:
    """
    Call Vision API using a service-account JSON key file for auth.
    Falls back to GOOGLE_VISION_API_KEY env var for key-based auth.
    """
    # Try service-account OAuth2 via google-auth if available
    try:
        from google.auth.transport.requests import Request as GoogleRequest
        from google.oauth2 import service_account

        creds = service_account.Credentials.from_service_account_file(
            creds_path,
            scopes=["https://www.googleapis.com/auth/cloud-vision"],
        )
        creds.refresh(GoogleRequest())
        headers = {
            "Authorization": f"Bearer {creds.token}",
            "Content-Type": "application/json",
        }
        resp = requests.post(_VISION_ENDPOINT, json=payload, headers=headers, timeout=_TIMEOUT)
        resp.raise_for_status()
        return resp.json()
    except ImportError:
        pass
    except Exception as e:
        raise RuntimeError(f"Vision API auth failed: {e}") from e

    # Fallback: API key in env
    api_key = _get_api_key_from_env()
    if api_key:
        resp = requests.post(f"{_VISION_ENDPOINT}?key={api_key}", json=payload, timeout=_TIMEOUT)
        resp.raise_for_status()
        return resp.json()

    raise RuntimeError("No valid Google Vision credentials found.")


def analyze(
    image_path: str,
    creds_path: str,
    progress_cb: Callable | None = None,
) -> list[dict]:
    """
    Run multi-feature Vision API analysis on image_path.
    Returns a list of result dicts with keys: type, value, confidence, extra.
    """
    if not os.path.isfile(image_path):
        return [{"error": f"File not found: {image_path}"}]

    if not (_is_path_set(creds_path) or _get_api_key_from_env()):
        return [
            {
                "error": "Google Vision credentials not configured — set GOOGLE_VISION_CREDENTIALS_PATH in config.ini",
                "_auth_error": True,
            }
        ]

    if progress_cb:
        progress_cb("[*] Google Vision: analysing image …")

    try:
        b64_image = _encode_image(image_path)
    except Exception as e:
        return [{"error": f"Could not read image file: {e}"}]

    payload = {
        "requests": [
            {
                "image": {"content": b64_image},
                "features": [
                    {"type": "WEB_DETECTION", "maxResults": 20},
                    {"type": "FACE_DETECTION", "maxResults": 10},
                    {"type": "LANDMARK_DETECTION", "maxResults": 5},
                    {"type": "OBJECT_LOCALIZATION", "maxResults": 15},
                    {"type": "LABEL_DETECTION", "maxResults": 15},
                    {"type": "SAFE_SEARCH_DETECTION"},
                ],
            }
        ]
    }

    try:
        response = _call_vision_api(payload, creds_path)
    except RuntimeError as e:
        # RuntimeError from _call_vision_api is always auth-related
        return [{"error": str(e), "_auth_error": True}]
    except Exception as e:
        return [{"error": str(e)}]

    responses = response.get("responses", [{}])
    if not responses:
        return [{"error": "Empty Vision API response"}]

    ann = responses[0]
    if "error" in ann:
        return [{"error": f"Vision API error: {ann['error'].get('message', 'unknown')}"}]

    results = []

    # Web detection
    wd = ann.get("webDetection", {})
    for entity in wd.get("webEntities") or []:
        desc = entity.get("description", "")
        score = entity.get("score", 0)
        if desc and score > 0.3:
            results.append(
                {
                    "type": "web_entity",
                    "value": desc,
                    "confidence": "high" if score > 0.7 else "medium",
                    "score": score,
                }
            )

    for page in (wd.get("pagesWithMatchingImages") or [])[:10]:
        url = page.get("url", "")
        title = page.get("pageTitle", "")
        if url:
            results.append(
                {
                    "type": "web_page_match",
                    "value": title or url,
                    "url": url,
                    "confidence": "high",
                    "full_matches": [i.get("url") for i in page.get("fullMatchingImages", [])],
                    "partial_matches": [
                        i.get("url") for i in page.get("partialMatchingImages", [])
                    ],
                }
            )

    for img in (wd.get("fullMatchingImages") or [])[:5]:
        results.append(
            {
                "type": "full_image_match",
                "value": img.get("url", ""),
                "url": img.get("url", ""),
                "confidence": "high",
            }
        )

    # Best guess label
    if wd.get("bestGuessLabels"):
        best = wd["bestGuessLabels"][0].get("label", "")
        if best:
            results.append(
                {
                    "type": "best_guess_label",
                    "value": best,
                    "confidence": "high",
                }
            )

    # Face detection
    for face in ann.get("faceAnnotations") or []:
        # detectionConfidence is a float (0.0–1.0); the likelihood strings
        # (VERY_LIKELY etc.) apply to individual attributes, not this field.
        det_conf_raw = face.get("detectionConfidence", 0.0)
        if isinstance(det_conf_raw, (int, float)):
            det_conf = "high" if det_conf_raw >= 0.7 else "medium" if det_conf_raw >= 0.4 else "low"
        else:
            # Fallback: treat unexpected string value via likelihood map
            _lmap = {
                "VERY_LIKELY": "high",
                "LIKELY": "high",
                "POSSIBLE": "medium",
                "UNLIKELY": "low",
                "VERY_UNLIKELY": "low",
            }
            det_conf = _lmap.get(str(det_conf_raw), "low")
        attrs = {
            k: face.get(k)
            for k in (
                "joyLikelihood",
                "sorrowLikelihood",
                "angerLikelihood",
                "surpriseLikelihood",
                "underExposedLikelihood",
                "blurredLikelihood",
                "headwearLikelihood",
                "panAngle",
                "tiltAngle",
                "rollAngle",
            )
            if face.get(k)
        }
        results.append(
            {
                "type": "face_detected",
                "value": f"Face detected (confidence: {face.get('detectionConfidence', 'n/a')})",
                "confidence": det_conf,
                "attributes": attrs,
            }
        )

    # Landmark detection
    for landmark in ann.get("landmarkAnnotations") or []:
        name = landmark.get("description", "")
        score = landmark.get("score", 0)
        locs = landmark.get("locations", [])
        lat = lon = None
        if locs:
            ll = locs[0].get("latLng", {})
            lat, lon = ll.get("latitude"), ll.get("longitude")
        results.append(
            {
                "type": "landmark",
                "value": name,
                "confidence": "high" if score > 0.7 else "medium",
                "score": score,
                "latitude": lat,
                "longitude": lon,
                "map_url": f"https://www.google.com/maps?q={lat},{lon}" if lat and lon else None,
            }
        )

    # Object localisation
    for obj in ann.get("localizedObjectAnnotations") or []:
        name = obj.get("name", "")
        score = obj.get("score", 0)
        if score > 0.4:
            results.append(
                {
                    "type": "detected_object",
                    "value": name,
                    "confidence": "high" if score > 0.75 else "medium",
                    "score": score,
                }
            )

    # Label detection
    for label in ann.get("labelAnnotations") or []:
        desc = label.get("description", "")
        score = label.get("score", 0)
        if score > 0.7:
            results.append(
                {
                    "type": "image_label",
                    "value": desc,
                    "confidence": "high" if score > 0.85 else "medium",
                    "score": score,
                }
            )

    # Safe search
    ss = ann.get("safeSearchAnnotation", {})
    if ss:
        risk_flags = [k for k, v in ss.items() if v in ("LIKELY", "VERY_LIKELY")]
        if risk_flags:
            results.append(
                {
                    "type": "safe_search_flag",
                    "value": f"Content flags: {', '.join(risk_flags)}",
                    "confidence": "high",
                    "safe_search": ss,
                }
            )

    if progress_cb:
        progress_cb(f"[+] Google Vision: {len(results)} annotations.")

    return results


def reinit():
    pass
