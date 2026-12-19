"""
modules/reverse_image/geo_module.py
Full image geolocation — two-stage pipeline:

  Stage 1 (always):  EXIF GPS extraction → Nominatim reverse-geocoding.
                     Fast, 100% accurate when GPS is present.

  Stage 2 (fallback, when no EXIF GPS):
                     GeoCLIP visual geolocation via isolated subprocess.
                     Predicts GPS from image content alone (architecture,
                     vegetation, signs, terrain).
                     Requires:  pip install geoclip
                     First run downloads ~1 GB of model weights.

Returns list[dict] with keys: type, value, source_name, source_url, confidence, extra_json
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from typing import Callable

_WORKER = os.path.join(os.path.dirname(__file__), "geo_worker.py")


def analyze(image_path: str, progress_cb: Callable | None = None) -> list[dict]:
    """Return geolocation findings for a local image file."""
    if not os.path.isfile(image_path):
        return [{"error": f"File not found: {image_path}"}]

    if progress_cb:
        progress_cb("[*] Geolocation: reading GPS metadata …")

    results: list[dict] = []

    # ── Stage 1: EXIF GPS ─────────────────────────────────────────────────────
    gps = _extract_gps(image_path)

    if gps:
        lat, lon = gps["latitude"], gps["longitude"]
        alt = gps.get("altitude_m")
        map_url = f"https://www.google.com/maps?q={lat},{lon}"

        results.append(
            {
                "type": "geo_coordinates",
                "value": (
                    f"GPS: {lat:.6f}°, {lon:.6f}°"
                    + (f"  |  Alt: {alt:.1f} m" if alt is not None else "")
                ),
                "source_name": "Geolocation",
                "source_url": map_url,
                "confidence": "high",
                "extra_json": {
                    "latitude": lat,
                    "longitude": lon,
                    "altitude_m": alt,
                    "map_url": map_url,
                    "source": "exif_gps",
                },
            }
        )

        if progress_cb:
            progress_cb(f"[*] Geolocation: GPS found ({lat:.5f}, {lon:.5f}) — reverse-geocoding …")

        location = _reverse_geocode(lat, lon)
        if location:
            results.append(
                {
                    "type": "geo_address",
                    "value": location.get("display_name", "Unknown"),
                    "source_name": "Geolocation",
                    "source_url": map_url,
                    "confidence": "high",
                    "extra_json": {
                        "latitude": lat,
                        "longitude": lon,
                        "nominatim": location,
                        "map_url": map_url,
                    },
                }
            )
            addr = location.get("address", {})
            country = addr.get("country", "")
            city = (
                addr.get("city") or addr.get("town") or addr.get("village") or addr.get("state", "")
            )
            if country or city:
                results.append(
                    {
                        "type": "geo_place",
                        "value": f"{city}, {country}".strip(", "),
                        "source_name": "Geolocation",
                        "source_url": map_url,
                        "confidence": "high",
                        "extra_json": {"city": city, "country": country, "map_url": map_url},
                    }
                )
        if progress_cb:
            progress_cb(
                f"[+] Geolocation: EXIF GPS — {location.get('display_name', '')[:60] if location else map_url}"
            )

    else:
        # ── Stage 2: GeoCLIP visual geolocation ──────────────────────────────
        if progress_cb:
            progress_cb("[*] Geolocation: no EXIF GPS — running GeoCLIP visual analysis …")

        geo_results = _run_geoclip(image_path, progress_cb)
        results.extend(geo_results)

        if not geo_results:
            results.append(
                {
                    "type": "geo_result",
                    "value": (
                        "No GPS found in EXIF and GeoCLIP visual geolocation unavailable.  "
                        "Install geoclip (pip install geoclip) for GPS-free geolocation."
                    ),
                    "source_name": "Geolocation",
                    "source_url": "",
                    "confidence": "low",
                    "extra_json": {"stage": "both_failed"},
                }
            )

    return results


# ── Stage 1 helpers ────────────────────────────────────────────────────────────


def _extract_gps(image_path: str) -> dict | None:
    """Extract GPS from EXIF. Returns dict with latitude/longitude or None."""
    try:
        from modules.reverse_image.exif_extractor import extract as exif_extract

        info = exif_extract(image_path)
        gps = info.get("gps", {})
        if gps.get("latitude") is not None:
            return gps
    except Exception:
        pass

    # Minimal PIL fallback
    try:
        from PIL import Image
        from PIL.ExifTags import GPSTAGS, TAGS

        img = Image.open(image_path)
        raw = img._getexif() if hasattr(img, "_getexif") else None
        if not raw:
            return None
        named = {TAGS.get(k, k): v for k, v in raw.items()}
        gps_ifd = named.get("GPSInfo")
        if not gps_ifd:
            return None
        gnamed = {GPSTAGS.get(k, k): v for k, v in gps_ifd.items()}

        def _dms(dms, ref):
            try:

                def _f(v):
                    if hasattr(v, "numerator"):
                        return v.numerator / v.denominator if v.denominator else 0.0
                    if isinstance(v, tuple) and len(v) == 2:
                        return v[0] / v[1] if v[1] else 0.0
                    return float(v)

                dec = _f(dms[0]) + _f(dms[1]) / 60 + _f(dms[2]) / 3600
                return -dec if ref in ("S", "W") else dec
            except Exception:
                return None

        lat = _dms(gnamed.get("GPSLatitude", []), gnamed.get("GPSLatitudeRef", "N"))
        lon = _dms(gnamed.get("GPSLongitude", []), gnamed.get("GPSLongitudeRef", "E"))
        if lat is not None and lon is not None:
            return {"latitude": round(lat, 7), "longitude": round(lon, 7)}
    except Exception:
        pass
    return None


def _reverse_geocode(lat: float, lon: float) -> dict | None:
    """Call Nominatim reverse geocoding (free, no key)."""
    try:
        import urllib.parse
        import urllib.request

        params = urllib.parse.urlencode(
            {
                "format": "json",
                "lat": lat,
                "lon": lon,
                "zoom": 14,
                "addressdetails": 1,
            }
        )
        req = urllib.request.Request(
            f"https://nominatim.openstreetmap.org/reverse?{params}",
            headers={"User-Agent": "OSINT-Profiler/2.0 (educational research tool)"},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:  # nosec B310
            data = json.loads(resp.read().decode())
        time.sleep(1.0)  # Nominatim rate-limit courtesy
        return data
    except Exception:
        return None


# ── Stage 2: GeoCLIP via subprocess ───────────────────────────────────────────


def _run_geoclip(image_path: str, progress_cb) -> list[dict]:
    """Run geo_worker.py subprocess and return formatted findings."""
    try:
        proc = subprocess.run(
            [sys.executable, _WORKER, image_path],
            capture_output=True,
            text=True,
            timeout=300,  # first run downloads model — be generous
        )

        # Find JSON line in stdout
        for line in reversed(proc.stdout.strip().splitlines()):
            line = line.strip()
            if line.startswith("{"):
                try:
                    data = json.loads(line)
                    break
                except json.JSONDecodeError:
                    continue
        else:
            # No JSON found
            err_hint = (proc.stderr or "").strip().splitlines()
            last = next((l for l in reversed(err_hint) if l.strip()), "no output")
            if "geoclip" in last.lower() or "install" in last.lower():
                return [
                    {
                        "type": "geo_result",
                        "value": "GeoCLIP not installed. Run: pip install geoclip",
                        "source_name": "Geolocation",
                        "source_url": "",
                        "confidence": "low",
                        "extra_json": {"install_hint": "pip install geoclip"},
                    }
                ]
            return []

        if data.get("error"):
            err = data["error"]
            if "install" in err.lower() or "geoclip" in err.lower():
                return [
                    {
                        "type": "geo_result",
                        "value": f"GeoCLIP: {err}",
                        "source_name": "Geolocation",
                        "source_url": "",
                        "confidence": "low",
                        "extra_json": {"error": err},
                    }
                ]
            return [{"error": err}]

        predictions = data.get("predictions", [])
        if not predictions:
            return []

        results: list[dict] = []

        # Top prediction — main finding
        top = predictions[0]
        lat, lon = top["lat"], top["lon"]
        score = top.get("score", 0.0)
        map_url = top["map_url"]
        conf = "high" if score > 0.5 else ("medium" if score > 0.2 else "low")

        results.append(
            {
                "type": "geo_visual",
                "value": f"Visual geolocation: {lat:.5f}°, {lon:.5f}°  (confidence: {score:.2%})",
                "source_name": "Geolocation",
                "source_url": map_url,
                "confidence": conf,
                "extra_json": {
                    "latitude": lat,
                    "longitude": lon,
                    "score": score,
                    "map_url": map_url,
                    "source": "geoclip_visual",
                    "method": "GeoCLIP — CLIP-based visual geolocation (no EXIF required)",
                },
            }
        )

        # Try to reverse-geocode the top prediction
        if progress_cb:
            progress_cb(
                f"[*] Geolocation: GeoCLIP top prediction ({lat:.4f}, {lon:.4f}) — reverse-geocoding …"
            )
        location = _reverse_geocode(lat, lon)
        if location:
            results.append(
                {
                    "type": "geo_address",
                    "value": location.get("display_name", "Unknown"),
                    "source_name": "Geolocation",
                    "source_url": map_url,
                    "confidence": conf,
                    "extra_json": {
                        "latitude": lat,
                        "longitude": lon,
                        "nominatim": location,
                        "map_url": map_url,
                        "source": "geoclip_visual",
                    },
                }
            )
            addr = location.get("address", {})
            country = addr.get("country", "")
            city = (
                addr.get("city") or addr.get("town") or addr.get("village") or addr.get("state", "")
            )
            if country or city:
                results.append(
                    {
                        "type": "geo_place",
                        "value": f"{city}, {country}".strip(", "),
                        "source_name": "Geolocation",
                        "source_url": map_url,
                        "confidence": conf,
                        "extra_json": {
                            "city": city,
                            "country": country,
                            "source": "geoclip_visual",
                        },
                    }
                )

        # Add alternative predictions (rank 2–5)
        for pred in predictions[1:]:
            p_lat, p_lon = pred["lat"], pred["lon"]
            p_map = pred["map_url"]
            p_score = pred.get("score", 0.0)
            results.append(
                {
                    "type": "geo_visual_alt",
                    "value": (
                        f"Alternative #{pred['rank']}: {p_lat:.5f}°, {p_lon:.5f}°  "
                        f"(score: {p_score:.2%})"
                    ),
                    "source_name": "Geolocation",
                    "source_url": p_map,
                    "confidence": "low",
                    "extra_json": {
                        "latitude": p_lat,
                        "longitude": p_lon,
                        "rank": pred["rank"],
                        "score": p_score,
                        "map_url": p_map,
                        "source": "geoclip_visual",
                    },
                }
            )

        if progress_cb:
            n = len([r for r in results if r.get("type") == "geo_visual"])
            progress_cb(f"[+] Geolocation: GeoCLIP — {n} visual prediction(s)")

        return results

    except subprocess.TimeoutExpired:
        return [
            {"error": "GeoCLIP timed out (300 s). Model may be downloading for the first time."}
        ]
    except Exception as e:
        return [{"error": f"GeoCLIP subprocess failed: {e}"}]
