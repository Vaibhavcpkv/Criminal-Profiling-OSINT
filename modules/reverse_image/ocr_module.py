"""
modules/reverse_image/ocr_module.py
OCR text extraction from images.

Engine priority:
  1. pytesseract  — requires the Tesseract-OCR binary on PATH
                    (pip install pytesseract  +  install Tesseract from tesseract-ocr.github.io)
  2. easyocr      — pip install easyocr  (downloads models on first run; ~200 MB)
  3. Pillow PIL   — ImageFilter sharpening pre-process only, then pytesseract

Returns list[dict] with keys: type, value, source_name, source_url, confidence, extra_json
"""

from __future__ import annotations

import os
from typing import Callable


def extract(image_path: str, progress_cb: Callable | None = None) -> list[dict]:
    """Extract text from image_path using the best available OCR engine."""
    if not os.path.isfile(image_path):
        return [{"error": f"File not found: {image_path}"}]

    if progress_cb:
        progress_cb("[*] OCR: extracting text from image …")

    # ── 1. Try pytesseract ────────────────────────────────────────────────────
    text = _try_pytesseract(image_path, progress_cb)
    engine_used = "pytesseract"

    # ── 2. Fallback: easyocr ──────────────────────────────────────────────────
    if text is None:
        text = _try_easyocr(image_path, progress_cb)
        engine_used = "easyocr"

    # ── No OCR available ──────────────────────────────────────────────────────
    if text is None:
        return [
            {
                "error": (
                    "No OCR engine available.  "
                    "Install one of:\n"
                    "  • Tesseract + pytesseract: https://tesseract-ocr.github.io/  "
                    "then  pip install pytesseract\n"
                    "  • easyocr: pip install easyocr"
                )
            }
        ]

    if not text.strip():
        return [
            {
                "type": "ocr_result",
                "value": "No text detected in image.",
                "source_name": "OCR",
                "source_url": "",
                "confidence": "low",
                "extra_json": {"engine": engine_used, "char_count": 0},
            }
        ]

    # Split text into up to 3 findings: full text + line-by-line summary
    cleaned = text.strip()
    lines = [l.strip() for l in cleaned.splitlines() if l.strip()]
    conf = "high" if len(cleaned) > 50 else "medium"

    results: list[dict] = [
        {
            "type": "ocr_text",
            "value": cleaned[:1500],
            "source_name": "OCR",
            "source_url": "",
            "confidence": conf,
            "extra_json": {
                "engine": engine_used,
                "char_count": len(cleaned),
                "line_count": len(lines),
                "preview": cleaned[:200],
            },
        }
    ]

    # Emit individual notable lines (emails, URLs, numbers) as separate findings
    import re

    patterns = {
        "ocr_email": r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",
        "ocr_url": r"https?://[^\s]+",
        "ocr_phone": r"[\+\(]?[0-9][0-9 \-\(\)]{7,}[0-9]",
    }
    seen: set[str] = set()
    for ftype, pat in patterns.items():
        for match in re.findall(pat, cleaned):
            if match not in seen:
                seen.add(match)
                results.append(
                    {
                        "type": ftype,
                        "value": match,
                        "source_name": "OCR",
                        "source_url": "",
                        "confidence": "medium",
                        "extra_json": {"engine": engine_used, "extracted_from": "ocr"},
                    }
                )

    if progress_cb:
        progress_cb(f"[+] OCR: {len(cleaned)} chars extracted ({engine_used})")

    return results


# ── Engine helpers ─────────────────────────────────────────────────────────────


def _preprocess(image_path: str):
    """Return a Pillow Image sharpened for better OCR accuracy."""
    from PIL import Image, ImageEnhance, ImageFilter

    img = Image.open(image_path).convert("RGB")
    img = ImageEnhance.Contrast(img).enhance(1.5)
    img = img.filter(ImageFilter.SHARPEN)
    return img


def _try_pytesseract(image_path: str, progress_cb) -> str | None:
    """Return text string or None if pytesseract/tesseract unavailable."""
    try:
        # Point to the installed Tesseract binary on Windows
        import os as _os

        import pytesseract

        _DEFAULT_WIN = r"C:\Program Files\Tesseract-OCR\tesseract.exe"
        if _os.path.isfile(_DEFAULT_WIN):
            pytesseract.pytesseract.tesseract_cmd = _DEFAULT_WIN
        img = _preprocess(image_path)
        text = pytesseract.image_to_string(img, config="--oem 3 --psm 6")
        return text
    except ImportError:
        return None
    except Exception as e:
        # Tesseract binary missing or other error
        if progress_cb:
            progress_cb(f"[!] OCR pytesseract skipped: {e}")
        return None


def _try_easyocr(image_path: str, progress_cb) -> str | None:
    """Return text string or None if easyocr unavailable."""
    try:
        import easyocr

        if progress_cb:
            progress_cb("[*] OCR: loading easyocr model (first run may download ~200 MB) …")
        reader = easyocr.Reader(["en"], verbose=False)
        results = reader.readtext(image_path, detail=0)
        return " ".join(results)
    except ImportError:
        return None
    except Exception as e:
        if progress_cb:
            progress_cb(f"[!] OCR easyocr skipped: {e}")
        return None
