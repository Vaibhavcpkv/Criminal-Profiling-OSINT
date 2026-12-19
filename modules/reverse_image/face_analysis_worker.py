"""
modules/reverse_image/face_analysis_worker.py
Standalone subprocess worker — runs DeepFace in an isolated Python process
that has no PyQt6/Qt DLLs loaded, avoiding the WinError 1114 DLL conflict.
Called by face_analysis_module.py via subprocess.run().
Prints a single JSON line to stdout.
"""

import json
import os
import sys


class _NumpySafeEncoder(json.JSONEncoder):
    """Convert numpy scalars/arrays to plain Python types for JSON serialization."""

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


# Suppress TF logging noise before any import
os.environ["TF_ENABLE_ONEDNN_OPTS"] = "0"
os.environ["TF_CPP_MIN_LOG_LEVEL"] = "3"
os.environ["CUDA_VISIBLE_DEVICES"] = "-1"  # hide GPU — CPU only

if len(sys.argv) < 2:
    print(json.dumps([{"error": "No image path provided"}]))
    sys.exit(0)

image_path = sys.argv[1]

if not os.path.isfile(image_path):
    print(json.dumps([{"error": f"File not found: {image_path}"}]))
    sys.exit(0)

try:
    from deepface import DeepFace

    try:
        analyses = DeepFace.analyze(
            img_path=image_path,
            actions=["age", "gender", "emotion", "race"],
            detector_backend="retinaface",
            enforce_detection=True,
            silent=True,
        )
    except Exception:
        analyses = DeepFace.analyze(
            img_path=image_path,
            actions=["age", "gender", "emotion", "race"],
            detector_backend="opencv",
            enforce_detection=False,
            silent=True,
        )

    if isinstance(analyses, dict):
        analyses = [analyses]

    results = []
    for i, face in enumerate(analyses):
        gender = face.get("dominant_gender") or face.get("gender", "")
        if isinstance(gender, dict):
            gender = max(gender, key=gender.get)

        emotion = face.get("dominant_emotion", "")
        race = face.get("dominant_race", "")
        age = face.get("age", "")
        region = face.get("region", {})

        summary = (
            f"Face #{i + 1}: Age ~{age}  |  Gender: {gender}  |  "
            f"Emotion: {emotion}  |  Race: {race}"
        )

        results.append(
            {
                "face_index": i + 1,
                "age": age,
                "gender": gender,
                "dominant_emotion": emotion,
                "dominant_race": race,
                "emotion_scores": face.get("emotion", {}),
                "race_scores": face.get("race", {}),
                "region": region,
                "summary": summary,
                "confidence": "medium",
            }
        )

    if not results:
        print(json.dumps([{"info": "No faces detected in the image."}]))
    else:
        print(json.dumps(results, cls=_NumpySafeEncoder))

except ValueError as e:
    err = str(e)
    if "Face could not be detected" in err or "No face" in err.lower():
        print(json.dumps([{"info": "No faces detected in the image."}]))
    else:
        print(json.dumps([{"error": f"Face analysis failed: {err}"}]))
except Exception as e:
    print(json.dumps([{"error": f"Face analysis failed: {e}"}]))
