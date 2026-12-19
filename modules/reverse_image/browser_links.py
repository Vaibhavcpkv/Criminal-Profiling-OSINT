"""
modules/reverse_image/browser_links.py
Build "open in browser" URLs for all major reverse-image search engines.
These require zero API keys and work for any public image URL.
For local files: returns None (caller handles browser upload fallback).
"""

from __future__ import annotations

import urllib.parse


def get_browser_links(image_url: str) -> dict[str, str]:
    """
    Return a dict of {engine_label: browser_url} for the given image URL.
    All links open the image directly in the engine's reverse-image search.
    """
    enc = urllib.parse.quote(image_url, safe="")
    return {
        "Google Lens": f"https://lens.google.com/uploadbyurl?url={enc}",
        "Google Images": f"https://www.google.com/searchbyimage?image_url={enc}",
        "Yandex Images": f"https://yandex.com/images/search?url={enc}&rpt=imageview",
        "TinEye": f"https://tineye.com/search/?url={enc}",
        "Bing Visual": f"https://www.bing.com/images/search?view=detailv2&iss=sbi&form=SBIVSP&q=imgurl:{enc}",
    }


def get_upload_links() -> dict[str, str]:
    """
    Return direct URLs for manual upload pages (for local files where URL-based links don't apply).
    User can manually drag their image to these pages.
    """
    return {
        "Google Lens": "https://lens.google.com/",
        "Google Images": "https://images.google.com/",
        "Yandex Images": "https://yandex.com/images/",
        "TinEye": "https://tineye.com/",
    }
