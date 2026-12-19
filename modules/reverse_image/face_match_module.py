"""
modules/reverse_image/face_match_module.py
DeepFace-based face identity matching — compares a target image against a
reference image and returns a match verdict with ArcFace similarity score.

Runs in an isolated subprocess to avoid DLL conflicts with Qt (same pattern
as face_analysis_module.py).

No extra dependencies beyond DeepFace (already installed for face_analysis).
Returns list[dict] with keys: type, value, source_name, source_url, confidence, extra_json
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from typing import Callable

_WORKER = os.path.join(os.path.dirname(__file__), "face_match_worker.py")


def match(image_path: str, reference_path: str, progress_cb: Callable | None = None) -> list[dict]:
    """
    Compare image_path against reference_path using DeepFace ArcFace model.
    Both must be local file paths containing a visible human face.
    """
    for label, path in [("Target", image_path), ("Reference", reference_path)]:
        if not os.path.isfile(path):
            return [{"error": f"{label} image not found: {path}"}]

    if progress_cb:
        progress_cb("[*] Face Match: comparing faces with ArcFace …")

    try:
        proc = subprocess.run(
            [sys.executable, _WORKER, image_path, reference_path],
            capture_output=True,
            text=True,
            timeout=180,
        )

        # Find JSON line in stdout (may have TF noise before it)
        for line in reversed(proc.stdout.strip().splitlines()):
            line = line.strip()
            if line.startswith("{"):
                try:
                    result = json.loads(line)
                    return _format_result(result)
                except json.JSONDecodeError:
                    continue

        err = (proc.stderr or "").strip().splitlines()
        last = next((l for l in reversed(err) if l.strip()), "no output")
        return [{"error": f"Face match returned no result. Last log: {last[:200]}"}]

    except subprocess.TimeoutExpired:
        return [{"error": "Face match timed out (180 s). Models may still be downloading."}]
    except Exception as e:
        return [{"error": f"Face match failed: {e}"}]


def _format_result(result: dict) -> list[dict]:
    """Turn the worker JSON into the standard finding list format."""
    if result.get("error"):
        return [{"error": result["error"]}]

    verdict = result.get("verdict", "Unknown")
    similarity = result.get("similarity_pct", 0.0)
    distance = result.get("distance", 1.0)
    threshold = result.get("threshold", 0.68)
    confidence = result.get("confidence", "low")
    verified = result.get("verified", False)

    value = (
        f"{verdict}  |  "
        f"Similarity: {similarity:.1f}%  |  "
        f"Distance: {distance:.4f}  (threshold: {threshold:.4f})  |  "
        f"Model: ArcFace"
    )

    findings = [
        {
            "type": "face_match_result",
            "value": value,
            "source_name": "Face Match",
            "source_url": "",
            "confidence": confidence,
            "extra_json": result,
        }
    ]

    # Add a clear verdict finding with high visibility
    verdict_type = "face_match_positive" if verified else "face_match_negative"
    findings.append(
        {
            "type": verdict_type,
            "value": f"{'✓ SAME PERSON' if verified else '✗ DIFFERENT PERSON'}  —  {similarity:.1f}% similarity",
            "source_name": "Face Match",
            "source_url": "",
            "confidence": confidence,
            "extra_json": {"verified": verified, "similarity_pct": similarity},
        }
    )

    return findings
