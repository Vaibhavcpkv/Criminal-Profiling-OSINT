"""
modules/reverse_image/face_analysis_module.py
Runs DeepFace in an isolated subprocess to avoid WinError 1114 DLL conflicts
between PyQt6's Qt DLLs and TensorFlow's _pywrap_tensorflow_internal.pyd.
Results are returned as JSON via stdout from face_analysis_worker.py.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from typing import Callable

_WORKER = os.path.join(os.path.dirname(__file__), "face_analysis_worker.py")


def analyze(image_path: str, progress_cb: Callable | None = None) -> list[dict]:
    """
    Detect faces and analyse attributes (age, gender, emotion, dominant race)
    via DeepFace running in an isolated subprocess.
    """
    if not os.path.isfile(image_path):
        return [{"error": f"File not found: {image_path}"}]

    if progress_cb:
        progress_cb("[*] Face Analysis: detecting faces …")

    try:
        proc = subprocess.run(
            [sys.executable, _WORKER, image_path],
            capture_output=True,
            text=True,
            timeout=180,  # DeepFace downloads models on first run — allow extra time
        )

        # stdout may contain TF log lines before the JSON — find the JSON line
        for line in reversed(proc.stdout.strip().splitlines()):
            line = line.strip()
            if line.startswith("[") or line.startswith("{"):
                try:
                    results = json.loads(line)
                    if isinstance(results, dict):
                        results = [results]
                    n = len([r for r in results if "face_index" in r])
                    if progress_cb and n:
                        progress_cb(f"[+] Face Analysis: {n} face(s) analysed.")
                    return results
                except json.JSONDecodeError:
                    continue

        # No JSON found — check stderr for clues
        err = (proc.stderr or "").strip().splitlines()
        last_err = next((l for l in reversed(err) if l.strip()), "no output")
        return [{"error": f"Face analysis returned no results. Last log: {last_err[:200]}"}]

    except subprocess.TimeoutExpired:
        return [{"error": "Face analysis timed out (180s). Models may still be downloading."}]
    except Exception as e:
        return [{"error": f"Face analysis failed: {e}"}]
