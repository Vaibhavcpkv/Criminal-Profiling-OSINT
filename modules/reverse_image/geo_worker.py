"""
modules/reverse_image/geo_worker.py
Isolated subprocess worker — runs GeoCLIP visual geolocation model.
Called by geo_module.py via subprocess.run().
Prints a single JSON line to stdout.

Usage:  python geo_worker.py <image_path>

GeoCLIP: pip install geoclip
  - CLIP-based model trained on geotagged images
  - Predicts GPS coordinates purely from visual content
  - No GPU required (CPU inference ~5-15 s per image)
  - First run downloads ~1 GB of model weights

Compatibility note:
  Newer versions of HuggingFace transformers (4.40+) changed
  CLIPModel.get_image_features() to return BaseModelOutputWithPooling
  instead of a plain torch.Tensor.  We monkey-patch ImageEncoder.forward
  here to extract .pooler_output before passing to the MLP projection.
"""

import json
import os
import sys

if len(sys.argv) < 2:
    print(json.dumps({"error": "No image path provided"}))
    sys.exit(0)

image_path = sys.argv[1]
if not os.path.isfile(image_path):
    print(json.dumps({"error": f"File not found: {image_path}"}))
    sys.exit(0)

try:
    import torch
    from geoclip import GeoCLIP

    # ── Compatibility patch for transformers >= 4.40 ──────────────────────────
    # In newer transformers, get_image_features() returns BaseModelOutputWithPooling
    # instead of a raw tensor.  Patch the forward method to handle both.
    from geoclip.model.image_encoder import ImageEncoder

    def _patched_forward(self, x):
        result = self.CLIP.get_image_features(pixel_values=x)
        # New transformers API: result is BaseModelOutputWithPooling;
        # the projected image embeddings live in .pooler_output
        if isinstance(result, torch.Tensor):
            features = result
        elif hasattr(result, "pooler_output"):
            features = result.pooler_output
        elif hasattr(result, "image_embeds"):
            features = result.image_embeds
        else:
            # Last resort — try to cast to tensor
            features = torch.tensor(result)
        features = self.mlp(features)
        return features

    ImageEncoder.forward = _patched_forward
    # ── End patch ─────────────────────────────────────────────────────────────

    model = GeoCLIP()

    # predict() returns (top_pred_gps, top_pred_prob)
    #   top_pred_gps : Tensor shape (top_k, 2)  — columns are [lat, lon]
    #   top_pred_prob: Tensor shape (top_k,)     — softmax probabilities
    top_pred_gps, top_pred_prob = model.predict(image_path, top_k=5)

    results = []
    for i in range(len(top_pred_gps)):
        lat = float(top_pred_gps[i][0])
        lon = float(top_pred_gps[i][1])
        score = float(top_pred_prob[i])
        results.append(
            {
                "rank": i + 1,
                "lat": lat,
                "lon": lon,
                "score": round(score, 6),
                "map_url": f"https://www.google.com/maps?q={lat:.6f},{lon:.6f}",
            }
        )

    if results:
        print(json.dumps({"predictions": results}))
    else:
        print(json.dumps({"error": "GeoCLIP returned no predictions"}))

except ImportError as e:
    print(json.dumps({"error": f"geoclip not installed: {e}. Run: pip install geoclip"}))
except Exception as e:
    import traceback

    print(
        json.dumps({"error": f"GeoCLIP inference failed: {e}", "traceback": traceback.format_exc()})
    )
