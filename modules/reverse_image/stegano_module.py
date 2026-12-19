"""
modules/reverse_image/stegano_module.py
Steganography detection — analyses images for hidden data.

Techniques (all local, no API required):
  1. LSB (Least Significant Bit) randomness — hidden data breaks the natural
     pixel-value distribution.  Uses a chi-square test on LSB planes.
  2. File size anomaly — image file is unexpectedly large for its dimensions/format.
  3. Metadata anomaly — unusual comment/XMP fields that may contain encoded data.
  4. Palette anomaly (for PNG/GIF) — unused palette entries may carry payload.
  5. Optional: stegano library extraction attempt (pip install stegano).

Returns list[dict] with keys: type, value, source_name, source_url, confidence, extra_json
"""

from __future__ import annotations

import os
from typing import Callable


def analyze(image_path: str, progress_cb: Callable | None = None) -> list[dict]:
    """Return steganography-detection findings for a local image file."""
    if not os.path.isfile(image_path):
        return [{"error": f"File not found: {image_path}"}]

    if progress_cb:
        progress_cb("[*] Steganography: scanning for hidden data …")

    try:
        from PIL import Image
    except ImportError:
        return [{"error": "Pillow not installed. Run: pip install Pillow"}]

    results: list[dict] = []
    alerts: list[str] = []
    findings: dict = {}

    try:
        img = Image.open(image_path)
        fmt = (img.format or "UNKNOWN").upper()
        w, h = img.size
        file_size = os.path.getsize(image_path)

        # ── 1. LSB chi-square test ────────────────────────────────────────────
        lsb_score, lsb_desc = _lsb_chi_square(img)
        findings["lsb_chi_score"] = round(lsb_score, 4)
        if lsb_score > 0.70:
            alerts.append(f"LSB anomaly detected (score {lsb_score:.2f}) — possible hidden payload")
        else:
            findings["lsb_note"] = f"LSB distribution normal (score {lsb_score:.2f})"

        # ── 2. File-size anomaly ──────────────────────────────────────────────
        expected_raw = w * h * 3  # naive RGB uncompressed estimate
        if fmt in ("JPEG", "JPG"):
            expected_compressed = expected_raw * 0.10  # typical JPEG ≈10 %
        elif fmt == "PNG":
            expected_compressed = expected_raw * 0.30  # PNG ≈30 %
        else:
            expected_compressed = expected_raw * 0.50

        size_ratio = file_size / expected_compressed if expected_compressed else 1.0
        findings["file_size_ratio"] = round(size_ratio, 3)
        if size_ratio > 2.5:
            alerts.append(
                f"File unexpectedly large (ratio {size_ratio:.1f}×) — "
                "may contain appended or embedded data"
            )

        # ── 3. Metadata / comment anomaly ─────────────────────────────────────
        meta_alerts = _check_metadata(img)
        alerts.extend(meta_alerts)
        findings["metadata_alerts"] = meta_alerts

        # ── 4. Palette anomaly (indexed images) ───────────────────────────────
        if img.mode in ("P", "PA"):
            palette_alert = _check_palette(img)
            if palette_alert:
                alerts.append(palette_alert)

        # ── 5. Try stegano library extraction (pip install stegano) ──────────
        stegano_result = _try_stegano_extract(image_path, progress_cb)
        if stegano_result:
            alerts.append(f"stegano LSB extraction found data: {stegano_result[:80]}")
            findings["stegano_extracted"] = stegano_result[:200]

        # ── Aggregate verdict ─────────────────────────────────────────────────
        # Require multiple signals to reduce false positives — single alerts
        # are common in normal images and not actionable.
        n_alerts = len(alerts)
        if n_alerts >= 4:
            verdict = "Steganographic content likely present"
            conf = "high"
        elif n_alerts >= 2:
            verdict = "Possible steganographic indicators found"
            conf = "medium"
        else:
            verdict = "No strong steganographic indicators detected"
            conf = "low"

        caveat = (
            "Heuristic analysis — single alerts are common in normal images. "
            "Only multiple correlated signals suggest real hidden data."
        )

        results.append(
            {
                "type": "stegano_analysis",
                "value": (
                    f"{verdict}  |  {n_alerts} alert(s)  |  "
                    f"LSB score: {lsb_score:.2f}  |  size ratio: {size_ratio:.2f}x"
                ),
                "source_name": "Steganography",
                "source_url": "",
                "confidence": conf,
                "extra_json": {
                    "verdict": verdict,
                    "caveat": caveat,
                    "alert_count": n_alerts,
                    "format": fmt,
                    "dimensions": f"{w}x{h}",
                    "file_size_kb": round(file_size / 1024, 1),
                    **findings,
                },
            }
        )

        for alert in alerts:
            results.append(
                {
                    "type": "stegano_alert",
                    "value": alert,
                    "source_name": "Steganography",
                    "source_url": "",
                    "confidence": "medium",
                    "extra_json": {"alert": alert},
                }
            )

        if progress_cb:
            progress_cb(f"[+] Steganography: {verdict}")

    except Exception as e:
        return [{"error": f"Steganography analysis failed: {e}"}]

    return results


# ── Detection helpers ──────────────────────────────────────────────────────────


def _lsb_chi_square(img) -> tuple[float, str]:
    """
    Chi-square test on LSB planes.
    Random-looking LSBs (chi-square p-value near 0.5) indicate possible payload.
    Returns (score 0–1, description).
    """
    try:
        rgb = img.convert("RGB")
        pixels = list(rgb.getdata())

        # Collect LSBs of all channels
        lsbs = [v & 1 for px in pixels for v in px]
        n = len(lsbs)
        if n == 0:
            return 0.0, "No pixel data"

        # Count 0s and 1s
        ones = sum(lsbs)
        zeros = n - ones
        expected = n / 2.0

        # Chi-square statistic for expected 50/50 distribution
        chi2 = ((zeros - expected) ** 2 + (ones - expected) ** 2) / expected
        # p-value approximation for 1 degree of freedom
        # A low chi2 (near 0) means very uniform 50/50 → suspicious (hidden data)
        # A high chi2 means natural bias → normal
        # Normalise chi2 to a 0–1 score: low chi2 → high suspicion
        score = max(0.0, min(1.0, 1.0 - chi2 / max(chi2, 10.0)))
        desc = f"chi2={chi2:.2f}, ones={ones}/{n} ({ones * 100 / n:.1f}%)"
        return score, desc

    except Exception as e:
        return 0.0, f"LSB check failed: {e}"


def _check_metadata(img) -> list[str]:
    """Check for anomalous metadata fields that may encode data."""
    alerts = []
    try:
        info = img.info or {}

        # Large comment fields
        for key in ("comment", "Comment", "xmp", "XMP", "exif", "icc_profile"):
            val = info.get(key)
            if val:
                if isinstance(val, (bytes, bytearray)):
                    sz = len(val)
                else:
                    sz = len(str(val))
                if sz > 500:
                    alerts.append(
                        f"Unusually large '{key}' metadata field ({sz} bytes) — "
                        "may contain encoded data"
                    )

        # PNG text chunks
        for key, val in info.items():
            if isinstance(val, str) and len(val) > 300 and key not in ("dpi",):
                alerts.append(f"Large text metadata field '{key}' ({len(val)} chars)")

    except Exception:
        pass
    return alerts


def _check_palette(img) -> str | None:
    """Check for unused/suspicious palette entries in indexed images."""
    try:
        palette = img.getpalette()
        if palette is None:
            return None
        # Count unique colours actually used
        pixels = set(img.getdata())
        total_slots = len(palette) // 3
        used_entries = len(pixels)
        unused = total_slots - used_entries
        if unused > total_slots * 0.25:
            return (
                f"Palette has {unused}/{total_slots} unused entries — "
                "unused palette slots may encode hidden data"
            )
    except Exception:
        pass
    return None


def _try_stegano_extract(image_path: str, progress_cb) -> str | None:
    """Attempt LSB extraction via the stegano library (optional dep)."""
    try:
        from stegano import lsb

        hidden = lsb.reveal(image_path)
        if hidden:
            return hidden
    except ImportError:
        pass  # Not installed — skip silently
    except Exception:
        pass
    return None
