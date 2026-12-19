"""
Entity Extractor — consolidates all regex-based entity extraction used across the codebase.
Replaces core/analyzer.py ad-hoc regexes and the auto-discovery logic in core/worker.py.
"""

import re
from dataclasses import dataclass, field

# ── Compiled patterns ─────────────────────────────────────────────────────────
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"\+?\d[\d\s\-\(\)]{7,15}\d")
_USERNAME_RE = re.compile(r"(?<!\w)@([A-Za-z0-9_]{3,30})(?!\w)")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|co|uk|de|fr|ru|cn|info|me|app|dev|xyz|onion)\b",
    re.IGNORECASE,
)
_ONION_RE = re.compile(r"[a-z2-7]{16,56}\.onion", re.IGNORECASE)


@dataclass
class ExtractedEntities:
    emails: list[str] = field(default_factory=list)
    phones: list[str] = field(default_factory=list)
    usernames: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    onion_addresses: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "emails": self.emails,
            "phones": self.phones,
            "usernames": self.usernames,
            "ips": self.ips,
            "domains": self.domains,
            "onion_addresses": self.onion_addresses,
        }

    def any(self) -> bool:
        return any(
            [self.emails, self.phones, self.usernames, self.ips, self.domains, self.onion_addresses]
        )


def extract(text: str) -> ExtractedEntities:
    """
    Extract all entity types from *text* and return an ExtractedEntities instance.
    """
    if not text:
        return ExtractedEntities()

    emails = list({m.lower() for m in _EMAIL_RE.findall(text)})
    phones = list(
        {_clean_phone(p) for p in _PHONE_RE.findall(text) if len(re.sub(r"\D", "", p)) >= 7}
    )
    usernames = list({m for m in _USERNAME_RE.findall(text)})
    ips = list({m for m in _IPV4_RE.findall(text) if _is_plausible_ip(m)})
    onions = list({m.lower() for m in _ONION_RE.findall(text)})
    # Domains: exclude IPs and overly short matches
    domains = list(
        {
            m.lower()
            for m in _DOMAIN_RE.findall(text)
            if m not in ips and len(m) > 4 and m not in onions
        }
    )

    return ExtractedEntities(
        emails=emails[:30],
        phones=phones[:15],
        usernames=usernames[:40],
        ips=ips[:20],
        domains=domains[:30],
        onion_addresses=onions[:10],
    )


def extract_from_findings(findings: list) -> ExtractedEntities:
    """
    Extract entities from a list of Finding ORM objects (uses their .value field).
    """
    combined = " ".join(f.value or "" for f in findings)
    return extract(combined)


def _clean_phone(raw: str) -> str:
    return re.sub(r"[\s\-\(\)]", "", raw)


def _is_plausible_ip(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


# Backwards compat shim (replaces core/analyzer.py)
def find_emails(text: str) -> list[str]:
    return extract(text).emails


def find_usernames(text: str) -> list[str]:
    return extract(text).usernames
