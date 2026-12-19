"""
modules/reverse_image/face_match_worker.py
Isolated subprocess worker — runs DeepFace.verify() to compare two face images.
Called by face_match_module.py via subprocess.run().
Prints a single JSON line to stdout.

Usage:  python face_match_worker.py <img1_path> <img2_path>
"""

import json
import os
import sys

# Suppress TF/CUDA noise before any import
os.environ["TF_ENABLE_ONEDNN_OPTS"] = "0"
os.environ["TF_CPP_MIN_LOG_LEVEL"] = "3"
os.environ["CUDA_VISIBLE_DEVICES"] = "-1"  # CPU only


class _NumpySafeEncoder(json.JSONEncoder):
    def default(self, obj):
        try:
            import numpy as np

            if isinstance(obj, np.integer):
                return int(obj)
            if isinstance(obj, np.floating):
                return float(obj)
            if isinstance(obj, np.ndarray):
                return obj.tolist()
        except ImportError:
            pass
        return super().default(obj)


if len(sys.argv) < 3:
    print(json.dumps({"error": "Usage: face_match_worker.py <img1> <img2>"}))
    sys.exit(0)

img1_path = sys.argv[1]
img2_path = sys.argv[2]

for p in (img1_path, img2_path):
    if not os.path.isfile(p):
        print(json.dumps({"error": f"File not found: {p}"}))
        sys.exit(0)

# ── Pre-check: validate images are readable and have minimum dimensions ──────
try:
    from PIL import Image as PILImage

    for label, p in [("Target", img1_path), ("Reference", img2_path)]:
        im = PILImage.open(p)
        w, h = im.size
        if w < 50 or h < 50:
            print(
                json.dumps(
                    {
                        "error": f"{label} image is too small ({w}x{h} px). "
                        f"Faces need at least 100x100 pixels for reliable detection."
                    }
                )
            )
            sys.exit(0)
except Exception as e:
    print(json.dumps({"error": f"Could not read image: {e}"}))
    sys.exit(0)


# ── Detector backends to try (in order of accuracy) ─────────────────────────
_DETECTORS = ["retinaface", "mtcnn", "ssd", "opencv"]


_last_error = ""


def _verify_with_detector(detector: str, enforce: bool) -> dict | None:
    """Try verification with a specific detector. Returns result dict or None."""
    global _last_error
    try:
        result = DeepFace.verify(
            img1_path=img1_path,
            img2_path=img2_path,
            model_name="ArcFace",
            detector_backend=detector,
            distance_metric="cosine",
            enforce_detection=enforce,
            silent=True,
        )
        return result
    except Exception as e:
        _last_error = f"{detector}({'strict' if enforce else 'relaxed'}): {e}"
        return None


def _detect_face_count(image_path: str, detector: str) -> int:
    """Check how many faces a detector finds in an image."""
    try:
        faces = DeepFace.extract_faces(
            img_path=image_path,
            detector_backend=detector,
            enforce_detection=False,
            align=False,
        )
        return len(faces) if faces else 0
    except Exception:
        return 0


try:
    from deepface import DeepFace

    # Try each detector backend until one works
    result = None
    used_detector = None

    for detector in _DETECTORS:
        # First try with enforcement (strict)
        result = _verify_with_detector(detector, enforce=True)
        if result is not None:
            used_detector = detector
            break

    if result is None:
        # All strict attempts failed — try relaxed with each detector
        for detector in _DETECTORS:
            result = _verify_with_detector(detector, enforce=False)
            if result is not None:
                used_detector = f"{detector} (relaxed)"
                break

    if result is None:
        # All detectors failed — provide diagnostic info
        diag = {}
        for label, p in [("target", img1_path), ("reference", img2_path)]:
            count = _detect_face_count(p, "opencv")
            diag[label] = count

        if diag["target"] == 0 and diag["reference"] == 0:
            msg = "No face detected in EITHER image."
        elif diag["target"] == 0:
            msg = f"No face detected in TARGET image. Reference has {diag['reference']} face(s)."
        elif diag["reference"] == 0:
            msg = f"No face detected in REFERENCE image. Target has {diag['target']} face(s)."
        else:
            msg = (
                f"Faces found (target: {diag['target']}, reference: {diag['reference']}) "
                f"but verification failed across all {len(_DETECTORS)} detector backends."
            )

        print(
            json.dumps(
                {
                    "error": msg
                    + " Ensure both images clearly show a frontal face with good lighting.",
                    "diagnostics": diag,
                    "detectors_tried": _DETECTORS,
                    "last_error": _last_error[:300],
                }
            )
        )
        sys.exit(0)

    # ── Success — format result ──────────────────────────────────────────────
    verified = bool(result.get("verified", False))
    distance = float(result.get("distance", 1.0))
    threshold = float(result.get("threshold", 0.68))
    similarity = max(0.0, min(100.0, (1.0 - distance / max(threshold, 0.001)) * 100.0))

    if verified:
        verdict = "MATCH — same person with high confidence"
        confidence = "high"
    elif distance < threshold * 1.3:
        verdict = "POSSIBLE MATCH — similar features, below threshold"
        confidence = "medium"
    else:
        verdict = "NO MATCH — different people"
        confidence = "low"

    output = {
        "verified": verified,
        "verdict": verdict,
        "distance": round(distance, 4),
        "threshold": round(threshold, 4),
        "similarity_pct": round(similarity, 1),
        "model": "ArcFace",
        "detector": used_detector,
        "distance_metric": "cosine",
        "confidence": confidence,
        "img1": os.path.basename(img1_path),
        "img2": os.path.basename(img2_path),
    }
    print(json.dumps(output, cls=_NumpySafeEncoder))

except ValueError as e:
    err = str(e)
    if "face" in err.lower() or "detect" in err.lower():
        print(
            json.dumps(
                {
                    "error": "Face detection failed across all backends. "
                    "Ensure both images clearly show a frontal face "
                    "with good lighting (minimum 100x100 pixels).",
                    "detail": err[:200],
                }
            )
        )
    else:
        print(json.dumps({"error": f"Face matching failed: {err}"}))
except Exception as e:
    print(json.dumps({"error": f"Face matching failed: {e}"}))
