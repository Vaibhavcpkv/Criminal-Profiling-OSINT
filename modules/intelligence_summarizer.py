"""
modules/intelligence_summarizer.py
Scoring engine that synthesises raw findings into a structured intelligence brief.
Pure Python — no UI imports.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Any

from app.db import SessionLocal
from app.models import Finding, Suspect

# ── Sensitivity tiers ─────────────────────────────────────────────────────────
_SENSITIVITY: dict[str, int] = {
    # Tier 1 — Critical (40)
    "data_breach": 40,
    "leaked_credential": 40,
    "password_hash": 40,
    "dark_web_mention": 40,
    "dark_web_profile": 38,
    "onion_address": 35,
    # Tier 2 — High (25–28)
    "home_address": 28,
    "email_found": 25,
    "phone_number": 25,
    "full_name": 22,
    "real_name": 22,
    "ip_address": 20,
    "location": 18,
    # Tier 3 — Medium (7–12)
    "social_profile": 12,
    "username_found": 12,
    "username": 12,
    "profile_url": 10,
    "relationship": 10,
    "bio": 8,
    "job_title": 8,
    "company": 8,
    "employer": 8,
    "education": 7,
    # Tier 4 — Low (2–3)
    "web_mention": 3,
    "public_post": 3,
    "tweet": 2,
    "comment": 2,
    "generic_info": 2,
    # Default for unmapped types
    "_default": 5,
}

_CONF_MULT: dict[str, float] = {"high": 3.0, "medium": 1.8, "low": 1.0}

_DARK_WEB_SOURCES = (
    "dark web",
    "ahmia",
    "onion",
    "tor2web",
    "dark web checker",
)


def _source_category(name: str) -> str:
    """Mirror of pdf_report._source_category — kept local to avoid circular imports."""
    n = (name or "").lower()
    if any(
        x in n
        for x in (
            "twitter",
            "reddit",
            "instagram",
            "facebook",
            "tiktok",
            "snapchat",
            "sherlock",
            "twitch",
            "discord",
            "telegram",
            "youtube",
            "pinterest",
            "tumblr",
            "vk",
            "mastodon",
        )
    ):
        return "social"
    if any(
        x in n
        for x in ("hibp", "breach", "leakcheck", "dehashed", "haveibeenpwned", "intelx", "paste")
    ):
        return "breach"
    if any(x in n for x in _DARK_WEB_SOURCES):
        return "darkweb"
    if any(
        x in n
        for x in (
            "shodan",
            "dns",
            "ip ",
            "whois",
            "virustotal",
            "urlscan",
            "censys",
            "web search",
            "abuseipdb",
        )
    ):
        return "infra"
    if any(x in n for x in ("linkedin", "github")):
        return "professional"
    if any(
        x in n
        for x in (
            "exif",
            "image hash",
            "yandex",
            "google lens",
            "google vision",
            "tineye",
            "face analysis",
            "ela",
            "ocr",
            "ai detection",
            "steganography",
            "geolocation",
            "face match",
        )
    ):
        return "image_recon"
    return "other"


def _corroboration_mult(source_count: int) -> float:
    if source_count >= 4:
        return 2.5
    if source_count == 3:
        return 2.0
    if source_count == 2:
        return 1.5
    return 1.0


def _risk_level(score: int) -> str:
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 35:
        return "Medium"
    if score >= 15:
        return "Low"
    return "Minimal"


def _severity_label(score: float) -> str:
    if score >= 100:
        return "critical"
    if score >= 40:
        return "high"
    if score >= 15:
        return "medium"
    return "low"


def _finding_category(finding_type: str, source_name: str) -> str:
    t = (finding_type or "").lower()
    if any(x in t for x in ("breach", "credential", "password", "leaked")):
        return "breach"
    if any(x in t for x in ("dark_web", "onion")):
        return "dark_web"
    if any(x in t for x in ("email", "phone", "name", "location", "address")):
        return "identity"
    if any(x in t for x in ("social", "profile", "username")):
        return "social"
    if any(x in t for x in ("ip", "dns", "domain", "shodan")):
        return "infrastructure"
    cat = _source_category(source_name)
    if cat in ("breach", "darkweb", "social", "infra", "professional"):
        return cat
    return "other"


def _make_headline(f: Finding) -> str:
    t = (f.type or "").lower()
    v = (f.value or "")[:60]
    src = f.source_name or "Unknown"
    if any(x in t for x in ("breach", "leaked_credential", "password_hash")):
        return f"Data breach found: {src}"
    if any(x in t for x in ("dark_web", "onion")):
        return f"Dark web mention detected — {src}"
    if "email" in t:
        return f"Email identified: {v}"
    if "phone" in t:
        return f"Phone number identified: {v}"
    if any(x in t for x in ("full_name", "real_name")):
        return f"Real name confirmed: {v}"
    if any(x in t for x in ("location", "address")):
        return f"Location data found: {v}"
    if "ip_address" in t:
        return f"IP address identified: {v}"
    return f"{(f.type or 'finding').replace('_', ' ').title()} — {src}"


def _make_detail(f: Finding) -> str:
    extra = f.extra_json or {}
    if isinstance(extra, dict):
        snippet = extra.get("snippet") or extra.get("description") or extra.get("detail") or ""
        if snippet:
            return str(snippet)[:200]
    return f"Source: {f.source_name or 'Unknown'}. Confidence: {f.confidence or 'low'}."


# ── Main public function ───────────────────────────────────────────────────────


def _score_findings(
    findings: list,
    target: str,
    input_type: str,
    scan_date: str,
    suspect_id: int | None = None,
) -> dict[str, Any]:
    """
    Core scoring engine — shared by build_intel_brief and build_batch_intel_brief.
    Accepts any pre-loaded list of Finding ORM objects.
    """
    if not findings:
        return {}

    # ── Corroboration map: (type, normalised_value) → set of source_names ────
    corr_map: dict[tuple, set] = defaultdict(set)
    for f in findings:
        key = (f.type, (f.value or "").strip().lower()[:80])
        corr_map[key].add(f.source_name or "unknown")

    # ── Per-finding scores ────────────────────────────────────────────────────
    MAX_RAW = 3600.0
    raw_total = 0.0
    scored: list[tuple[float, Any]] = []
    for f in findings:
        tier = _SENSITIVITY.get(f.type or "", _SENSITIVITY["_default"])
        conf = _CONF_MULT.get(f.confidence or "low", 1.0)
        key = (f.type, (f.value or "").strip().lower()[:80])
        corr = _corroboration_mult(len(corr_map[key]))
        s = tier * conf * corr
        raw_total += s
        scored.append((s, f))

    risk_score = min(100, int((raw_total / MAX_RAW) * 100))

    # ── Identity cluster ──────────────────────────────────────────────────────
    _IDENTITY_TYPES: dict[str, set[str]] = {
        "emails": {"email_found", "email"},
        "phones": {"phone_number", "phone", "phone_carrier"},
        "names": {"full_name", "real_name", "name"},
        "locations": {"location", "city", "country", "region"},
        "usernames": {"username_found", "username", "profile_username"},
    }
    identity_cluster: dict[str, list[str]] = {k: [] for k in _IDENTITY_TYPES}
    seen_identity: dict[str, set[str]] = {k: set() for k in _IDENTITY_TYPES}
    for f in findings:
        if (f.confidence or "low") not in ("high", "medium"):
            continue
        for cluster_key, types in _IDENTITY_TYPES.items():
            if (f.type or "").lower() in types:
                val = (f.value or "").strip()
                if val and val.lower() not in seen_identity[cluster_key]:
                    seen_identity[cluster_key].add(val.lower())
                    identity_cluster[cluster_key].append(val)

    # ── Digital footprint ─────────────────────────────────────────────────────
    all_sources: set[str] = set()
    cats: dict[str, set[str]] = {
        "social": set(),
        "breach": set(),
        "darkweb": set(),
        "infra": set(),
        "professional": set(),
        "image_recon": set(),
        "other": set(),
    }
    conf_counts = {"high": 0, "medium": 0, "low": 0}
    for f in findings:
        src = f.source_name or "Unknown"
        all_sources.add(src)
        cat = _source_category(src)
        cats.get(cat, cats["other"]).add(src)
        c = f.confidence or "low"
        if c in conf_counts:
            conf_counts[c] += 1

    total = len(findings)
    high_pct = round(conf_counts["high"] / total * 100, 1) if total else 0.0

    digital_footprint = {
        "total_platforms": len(all_sources),
        "total_findings": total,
        "high_confidence_count": conf_counts["high"],
        "medium_confidence_count": conf_counts["medium"],
        "low_confidence_count": conf_counts["low"],
        "high_confidence_pct": high_pct,
        "categories": {k: sorted(v) for k, v in cats.items()},
    }

    # ── Top 10 risk items ─────────────────────────────────────────────────────
    scored.sort(key=lambda x: x[0], reverse=True)
    top_risks: list[dict] = []
    seen_headlines: set[str] = set()
    for item_score, f in scored[:30]:
        headline = _make_headline(f)
        if headline in seen_headlines:
            continue
        seen_headlines.add(headline)
        top_risks.append(
            {
                "severity": _severity_label(item_score),
                "category": _finding_category(f.type or "", f.source_name or ""),
                "headline": headline,
                "detail": _make_detail(f),
                "source": f.source_name or "Unknown",
                "confidence": f.confidence or "low",
                "score": round(item_score, 1),
            }
        )
        if len(top_risks) >= 10:
            break

    # ── Cross-source correlations ─────────────────────────────────────────────
    correlations: list[dict] = []
    for (ftype, fval), sources in corr_map.items():
        if len(sources) < 2:
            continue
        sc = len(sources)
        correlations.append(
            {
                "finding_type": ftype,
                "value": fval,
                "confirmed_by": sorted(sources),
                "source_count": sc,
                "confidence": "high",
                "significance": (
                    f"{(ftype or 'value').replace('_', ' ').title()} confirmed by "
                    f"{sc} independent source{'s' if sc > 1 else ''}"
                ),
            }
        )
    correlations.sort(key=lambda x: x["source_count"], reverse=True)

    # ── Notable patterns ──────────────────────────────────────────────────────
    patterns: list[str] = []
    platform_count = len(all_sources)
    if platform_count >= 15:
        patterns.append(
            f"Extremely broad digital footprint — found across {platform_count} platforms"
        )
    elif platform_count >= 10:
        patterns.append(f"Wide digital footprint — active across {platform_count} platforms")
    elif platform_count >= 5:
        patterns.append(f"Moderate digital footprint — {platform_count} platforms with findings")

    breach_count = len(cats.get("breach", set()))
    if breach_count >= 3:
        patterns.append(
            f"{breach_count} separate breach databases returned results — high exposure risk"
        )
    elif breach_count >= 1:
        patterns.append("Breach database match found — credentials may be exposed")

    if len(cats.get("darkweb", set())) > 0:
        patterns.append("Dark web presence confirmed — requires immediate attention")

    social_count = len(cats.get("social", set()))
    if social_count == 0 and platform_count > 0:
        patterns.append("No social media presence detected — unusual digital profile")
    elif social_count >= 8:
        patterns.append(f"Active on {social_count} social platforms — high public exposure")

    sherlock_hits = sum(1 for f in findings if "sherlock" in (f.source_name or "").lower())
    if sherlock_hits >= 12:
        patterns.append(
            f"Username found on {sherlock_hits}+ platforms — consistent cross-platform identity"
        )
    elif sherlock_hits >= 5:
        patterns.append(f"Username enumeration returned {sherlock_hits} platform matches")

    name_sources: set[str] = set()
    for f in findings:
        if (f.type or "") in ("full_name", "real_name") and (f.confidence or "low") in (
            "high",
            "medium",
        ):
            name_sources.add(f.source_name or "")
    if len(name_sources) >= 4:
        patterns.append(f"High-confidence real name extracted from {len(name_sources)} sources")
    elif len(name_sources) >= 2:
        patterns.append(f"Real name corroborated by {len(name_sources)} independent sources")

    strong_corr = sum(1 for c in correlations if c["source_count"] >= 3)
    if strong_corr >= 3:
        patterns.append(
            f"{strong_corr} data points corroborated by 3+ independent sources — high reliability"
        )

    if high_pct >= 70:
        patterns.append(
            f"{high_pct}% of findings are high-confidence — very reliable intelligence picture"
        )
    elif high_pct <= 20 and total >= 10:
        patterns.append(f"Only {high_pct}% high-confidence findings — treat results with caution")

    return {
        "suspect_id": suspect_id,
        "target": target,
        "input_type": input_type,
        "scan_date": scan_date,
        "risk_score": risk_score,
        "risk_level": _risk_level(risk_score),
        "identity_cluster": identity_cluster,
        "digital_footprint": digital_footprint,
        "top_risks": top_risks,
        "correlations": correlations[:15],
        "notable_patterns": patterns,
        "data_quality": {
            "sources_queried": len(all_sources),
            "sources_with_findings": len(all_sources),
            "total_findings": total,
        },
    }


def build_intel_brief(suspect_id: int) -> dict[str, Any]:
    """
    Load all findings for suspect_id from DB and produce a scored IntelBrief dict.
    Returns an empty dict if the suspect is not found or has no findings.
    Designed to be called from a background thread.
    """
    try:
        with SessionLocal() as db:
            suspect = db.query(Suspect).filter(Suspect.id == suspect_id).first()
            if not suspect:
                return {}
            findings = db.query(Finding).filter(Finding.suspect_id == suspect_id).all()
            for f in findings:
                db.expunge(f)
            db.expunge(suspect)
    except Exception:
        return {}

    scan_date = (suspect.scan_date or suspect.created_at or datetime.now()).isoformat(
        timespec="seconds"
    )

    return _score_findings(
        findings=findings,
        target=suspect.input_value or "",
        input_type=suspect.input_type or "",
        scan_date=scan_date,
        suspect_id=suspect_id,
    )


def build_batch_intel_brief(suspect_ids: list[int]) -> dict[str, Any]:
    """
    Aggregate all findings across every suspect in a batch scan and produce
    a single scored IntelBrief covering the full batch.
    Designed to be called from a background thread.
    """
    if not suspect_ids:
        return {}

    try:
        with SessionLocal() as db:
            suspects = []
            all_findings = []
            for sid in suspect_ids:
                suspect = db.query(Suspect).filter(Suspect.id == sid).first()
                if not suspect:
                    continue
                findings = db.query(Finding).filter(Finding.suspect_id == sid).all()
                for f in findings:
                    db.expunge(f)
                db.expunge(suspect)
                suspects.append(suspect)
                all_findings.extend(findings)
    except Exception:
        return {}

    if not suspects or not all_findings:
        return {}

    # Build a readable combined target label
    values = [s.input_value for s in suspects if s.input_value]
    if len(values) <= 3:
        target = "Batch: " + ",  ".join(values)
    else:
        target = f"Batch: {values[0]},  {values[1]}  +{len(values) - 2} more"

    scan_date = (suspects[0].scan_date or suspects[0].created_at or datetime.now()).isoformat(
        timespec="seconds"
    )

    brief = _score_findings(
        findings=all_findings,
        target=target,
        input_type="BATCH",
        scan_date=scan_date,
        suspect_id=None,
    )

    # Annotate with batch-specific pattern
    if len(suspects) > 1:
        brief.setdefault("notable_patterns", []).insert(
            0,
            f"Batch scan across {len(suspects)} targets — "
            f"{len(all_findings)} total findings aggregated",
        )

    return brief
