"""
modules/reverse_image/ela_module.py
Error Level Analysis — detects image manipulation by analysing JPEG compression
artifact differences.  Re-saves the image at quality=95 and computes a per-pixel
difference; regions that were modified since the last save cycle show up brighter.

No external API required — Pillow only.
Returns list[dict] with keys: type, value, source_name, source_url, confidence, extra_json
"""

from __future__ import annotations

import os
import tempfile
from typing import Callable


def analyze(image_path: str, progress_cb: Callable | None = None) -> list[dict]:
    """Run Error Level Analysis on a local image file."""
    if not os.path.isfile(image_path):
        return [{"error": f"File not found: {image_path}"}]

    if progress_cb:
        progress_cb("[*] ELA: running error level analysis …")

    try:
        from PIL import Image, ImageChops, ImageEnhance
    except ImportError:
        return [{"error": "Pillow not installed. Run: pip install Pillow"}]

    try:
        original = Image.open(image_path).convert("RGB")
        fmt = (original.format or "UNKNOWN").upper()
        is_jpeg = fmt in ("JPEG", "JPG") or image_path.lower().endswith((".jpg", ".jpeg"))

        # Re-save at quality=95 then load back for comparison
        tmp_fd, tmp_path = tempfile.mkstemp(suffix=".jpg")
        os.close(tmp_fd)
        try:
            original.save(tmp_path, "JPEG", quality=95)
            resaved = Image.open(tmp_path).convert("RGB")

            ela_img = ImageChops.difference(original, resaved)
            extrema = ela_img.getextrema()  # [(min,max), (min,max), (min,max)]
            max_diff = max(ch[1] for ch in extrema)

            # Amplify difference for statistics
            scale = (255.0 / max_diff) if max_diff else 1.0
            ela_amp = ImageEnhance.Brightness(ela_img).enhance(scale)

            flat = [v for rgb in ela_amp.getdata() for v in rgb]
            n = len(flat)
            mean_val = sum(flat) / n if n else 0.0

            # Variance via two-pass (avoid stdlib statistics for large images)
            variance = (sum((v - mean_val) ** 2 for v in flat) / n) if n else 0.0
            stdev_val = variance**0.5

            # Anomalous pixels: ELA value > 50 after amplification
            high_threshold = 50
            high_pixels = sum(1 for v in flat if v > high_threshold)
            high_ratio = high_pixels / n if n else 0.0

        finally:
            try:
                os.unlink(tmp_path)
            except Exception:
                pass

        # --- Determine manipulation likelihood ---
        if mean_val > 60 or high_ratio > 0.30:
            likelihood = "high"
            verdict = "Possible manipulation detected"
            conf = "high"
        elif mean_val > 30 or high_ratio > 0.15:
            likelihood = "medium"
            verdict = "Minor compression anomalies detected"
            conf = "medium"
        else:
            likelihood = "low"
            verdict = "No significant manipulation detected"
            conf = "low"

        extra = {
            "mean_ela_value": round(mean_val, 2),
            "max_channel_diff": int(max_diff),
            "stdev": round(stdev_val, 2),
            "high_pixel_ratio": round(high_ratio, 4),
            "manipulation_likelihood": likelihood,
            "original_format": fmt,
            "is_jpeg_source": is_jpeg,
        }

        results: list[dict] = [
            {
                "type": "ela_analysis",
                "value": (
                    f"{verdict}  |  mean ELA: {mean_val:.1f}  |  "
                    f"anomalous pixels: {high_ratio * 100:.1f}%  |  max diff: {max_diff}"
                ),
                "source_name": "ELA",
                "source_url": "",
                "confidence": conf,
                "extra_json": extra,
            }
        ]

        # Warn if not JPEG — ELA is unreliable for lossless formats
        if not is_jpeg:
            results.append(
                {
                    "type": "ela_note",
                    "value": (
                        f"Note: source format is {fmt} (not JPEG).  "
                        "ELA is most reliable on JPEG images; lossless/PNG sources always "
                        "produce high ELA — results should be interpreted with caution."
                    ),
                    "source_name": "ELA",
                    "source_url": "",
                    "confidence": "low",
                    "extra_json": {"note": "non_jpeg_source"},
                }
            )

        if progress_cb:
            progress_cb(f"[+] ELA: done — {likelihood} manipulation likelihood")

        return results

    except Exception as e:
        return [{"error": f"ELA analysis failed: {e}"}]
