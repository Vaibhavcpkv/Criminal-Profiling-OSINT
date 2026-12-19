"""
modules/reverse_image/exif_extractor.py
Extract EXIF metadata, GPS coordinates, and perceptual hashes from images.
Uses only Pillow (already in requirements) + optional imagehash.
Runs entirely locally — no network, no API keys required.
"""

from __future__ import annotations

import os
import struct
from datetime import datetime
from typing import Optional

from PIL import Image
from PIL.ExifTags import GPSTAGS, TAGS

try:
    from pillow_heif import register_heif_opener

    register_heif_opener()
except ImportError:
    pass  # HEIC/HEIF support unavailable — other formats unaffected


# ── GPS helpers ───────────────────────────────────────────────────────────────


def _to_decimal(dms_value, ref: str) -> Optional[float]:
    """Convert EXIF DMS tuple/IFDRational to decimal degrees."""
    try:

        def _frac(v):
            # Handle IFDRational, tuple (num, denom), or plain number
            if hasattr(v, "numerator"):
                return v.numerator / v.denominator if v.denominator else 0.0
            if isinstance(v, tuple) and len(v) == 2:
                return v[0] / v[1] if v[1] else 0.0
            return float(v)

        d = _frac(dms_value[0])
        m = _frac(dms_value[1])
        s = _frac(dms_value[2])
        dec = d + m / 60.0 + s / 3600.0
        if ref in ("S", "W"):
            dec = -dec
        return round(dec, 7)
    except Exception:
        return None


def _parse_gps(gps_ifd: dict) -> dict:
    """Parse GPSInfo IFD into a clean dict with decimal coordinates."""
    named = {}
    for tag_id, val in gps_ifd.items():
        name = GPSTAGS.get(tag_id, str(tag_id))
        named[name] = val

    result: dict = {}
    lat = _to_decimal(named.get("GPSLatitude"), named.get("GPSLatitudeRef", "N"))
    lon = _to_decimal(named.get("GPSLongitude"), named.get("GPSLongitudeRef", "E"))
    if lat is not None and lon is not None:
        result["latitude"] = lat
        result["longitude"] = lon
        result["map_url"] = f"https://www.google.com/maps?q={lat},{lon}"
        result["dms_raw"] = {
            "lat": str(named.get("GPSLatitude", "")),
            "lat_ref": named.get("GPSLatitudeRef", ""),
            "lon": str(named.get("GPSLongitude", "")),
            "lon_ref": named.get("GPSLongitudeRef", ""),
        }

    alt_val = named.get("GPSAltitude")
    if alt_val is not None:
        try:
            alt = (
                float(alt_val)
                if not hasattr(alt_val, "numerator")
                else alt_val.numerator / (alt_val.denominator or 1)
            )
            ref = named.get("GPSAltitudeRef", 0)
            # GPSAltitudeRef may be int (0=above, 1=below) or bytes (b'\x00'/b'\x01')
            # depending on Pillow version and EXIF encoding — normalise to int
            if isinstance(ref, bytes):
                ref = ref[0] if ref else 0
            result["altitude_m"] = round((-alt if ref == 1 else alt), 2)
        except Exception:
            pass

    speed = named.get("GPSSpeed")
    if speed is not None:
        try:
            result["speed"] = (
                float(speed)
                if not hasattr(speed, "numerator")
                else speed.numerator / (speed.denominator or 1)
            )
            result["speed_ref"] = named.get("GPSSpeedRef", "K")
        except Exception:
            pass

    ts = named.get("GPSTimeStamp")
    ds = named.get("GPSDateStamp")
    if ts and ds:
        try:
            hh = int(float(ts[0]))
            mm = int(float(ts[1]))
            ss = int(float(ts[2]))
            result["gps_timestamp"] = f"{ds} {hh:02d}:{mm:02d}:{ss:02d} UTC"
        except Exception:
            pass

    return result


# ── Perceptual hash ───────────────────────────────────────────────────────────


def _compute_hashes(img: Image.Image) -> dict:
    """Compute perceptual hashes; gracefully skip if imagehash not installed."""
    result = {}
    try:
        import imagehash

        result["phash"] = str(imagehash.phash(img))
        result["dhash"] = str(imagehash.dhash(img))
        result["average_hash"] = str(imagehash.average_hash(img))
    except ImportError:
        # imagehash not installed — skip silently
        pass
    except Exception:
        pass
    return result


# ── Main extractor ────────────────────────────────────────────────────────────


def extract(image_path: str) -> dict:
    """
    Extract all available metadata from the image at image_path.

    Returns a dict with keys:
        basic       – format, mode, size, file_size_bytes
        exif        – dict of human-readable tag → value
        gps         – parsed GPS data (lat, lon, map_url, altitude, …)
        device      – camera make, model, software, lens
        timestamp   – DateTimeOriginal, DateTimeDigitized
        hashes      – phash, dhash, average_hash
        error       – set if PIL could not open the file
    """
    result: dict = {
        "basic": {},
        "exif": {},
        "gps": {},
        "device": {},
        "timestamp": {},
        "hashes": {},
    }

    if not os.path.isfile(image_path):
        result["error"] = f"File not found: {image_path}"
        return result

    try:
        img = Image.open(image_path)
    except Exception as e:
        result["error"] = f"Cannot open image: {e}"
        return result

    # Basic image info
    result["basic"] = {
        "format": img.format or "Unknown",
        "mode": img.mode,
        "width": img.width,
        "height": img.height,
        "file_size_bytes": os.path.getsize(image_path),
    }

    # Perceptual hashes (convert to RGB first for consistency)
    try:
        img_rgb = img.convert("RGB")
        result["hashes"] = _compute_hashes(img_rgb)
    except Exception:
        pass

    # EXIF extraction
    try:
        raw_exif = img._getexif()  # returns {tag_id: value} or None
    except Exception:
        raw_exif = None

    if not raw_exif:
        return result

    exif: dict = {}
    for tag_id, value in raw_exif.items():
        tag_name = TAGS.get(tag_id, str(tag_id))
        try:
            # Convert IFDRational and bytes to serialisable types
            if isinstance(value, bytes):
                try:
                    value = value.decode("utf-8", errors="replace")
                except Exception:
                    value = value.hex()
            elif hasattr(value, "numerator"):
                value = float(value)
            elif isinstance(value, tuple) and tag_name != "GPSInfo":
                value = str(value)
        except Exception:
            value = str(value)

        if tag_name == "GPSInfo" and isinstance(value, dict):
            result["gps"] = _parse_gps(value)
        else:
            exif[tag_name] = value

    result["exif"] = exif

    # Device info
    result["device"] = {
        k: exif.get(k, "")
        for k in (
            "Make",
            "Model",
            "Software",
            "LensMake",
            "LensModel",
            "ExifVersion",
            "FlashPixVersion",
        )
        if exif.get(k)
    }

    # Timestamps
    for k in ("DateTimeOriginal", "DateTimeDigitized", "DateTime"):
        if exif.get(k):
            result["timestamp"][k] = str(exif[k])

    return result


def format_summary(info: dict) -> str:
    """
    Build a human-readable multi-line summary of the extraction result.
    Used as the Finding.value in the DB.
    """
    lines = []
    b = info.get("basic", {})
    if b:
        size_mb = b.get("file_size_bytes", 0) / (1024 * 1024)
        lines.append(
            f"Format: {b.get('format')}  |  "
            f"{b.get('width')}×{b.get('height')} px  |  "
            f"{size_mb:.2f} MB  |  Mode: {b.get('mode')}"
        )

    h = info.get("hashes", {})
    if h.get("phash"):
        lines.append(f"pHash: {h['phash']}  |  dHash: {h.get('dhash', 'n/a')}")

    d = info.get("device", {})
    if d:
        lines.append(
            f"Camera: {d.get('Make', '')} {d.get('Model', '')}".strip()
            + (f"  |  Software: {d['Software']}" if d.get("Software") else "")
        )
        if d.get("LensModel"):
            lines.append(f"Lens: {d['LensModel']}")

    ts = info.get("timestamp", {})
    for label, key in [
        ("Taken", "DateTimeOriginal"),
        ("Digitized", "DateTimeDigitized"),
        ("Modified", "DateTime"),
    ]:
        if ts.get(key):
            lines.append(f"{label}: {ts[key]}")

    gps = info.get("gps", {})
    if gps.get("latitude") is not None:
        lines.append(
            f"GPS: {gps['latitude']:.6f}°, {gps['longitude']:.6f}°"
            + (f"  |  Alt: {gps.get('altitude_m')} m" if gps.get("altitude_m") is not None else "")
        )

    return "\n".join(lines) if lines else "No extractable metadata found."
