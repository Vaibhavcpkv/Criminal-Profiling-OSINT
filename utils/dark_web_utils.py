"""
Shared dark web utility functions.
Centralises is_dark_web_finding() and extract_onion_address() which were
previously duplicated across graph_generator, timeline_generator, and pdf_report.
"""

import re

DARK_WEB_SOURCES = [
    "ahmia.fi",
    "ahmia",
    "torch",
    "dark web",
    "darkweb",
    "onion",
    ".onion",
    "dark forums",
    "onion paste",
]

_ONION_RE = re.compile(r"([a-z2-7]{16,56}\.onion)", re.IGNORECASE)


def is_dark_web_finding(finding) -> bool:
    """Return True if *finding* originates from a dark-web source."""
    source = (finding.source_name or "").lower()
    ftype = (finding.type or "").lower()
    return any(ds in source for ds in DARK_WEB_SOURCES) or "darkweb" in ftype


def extract_onion_address(value: str) -> str | None:
    """Extract the first .onion address from *value*, or None."""
    if not value:
        return None
    match = _ONION_RE.search(value)
    return match.group(1) if match else None
