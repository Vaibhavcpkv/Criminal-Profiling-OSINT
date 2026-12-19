# modules/correlation_engine.py

"""
Correlation Engine for OSINT Profiler.
Identifies relationships across findings: shared emails, phones, usernames, locations.
"""

import re
from collections import defaultdict
from typing import Any, Dict, List

from app.db import SessionLocal
from app.models import Finding, Suspect


class CorrelationEngine:
    """Analyzes correlations between OSINT findings."""

    def analyze_batch(self, suspect_ids: List[int]) -> Dict[str, Any]:
        """
        Analyze correlations across one or more suspects.
        Returns correlations, extracted new identifiers, and statistics.
        """
        results = {
            "correlations": [],
            "new_identifiers": {"emails": [], "usernames": [], "phones": []},
            "statistics": {},
        }

        db = SessionLocal()
        try:
            suspects = db.query(Suspect).filter(Suspect.id.in_(suspect_ids)).all()
            all_findings = db.query(Finding).filter(Finding.suspect_id.in_(suspect_ids)).all()

            if not suspects:
                return results

            # ── Extract identifiers from all finding values ──────────────────
            emails: set[str] = set()
            phones: set[str] = set()
            usernames: set[str] = set()
            locations: set[str] = set()

            for f in all_findings:
                value = f.value or ""
                emails.update(
                    re.findall(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", value)
                )
                phones.update(re.findall(r"\+?\d[\d\s\-]{8,14}\d", value))
                usernames.update(re.findall(r"@(\w{3,30})", value))
                # Simple location heuristic: look for "City, Country" style patterns
                locations.update(re.findall(r"\b([A-Z][a-z]+(?:,\s*[A-Z][a-z]+)+)\b", value))

            results["new_identifiers"] = {
                "emails": list(emails)[:20],
                "phones": list(phones)[:10],
                "usernames": list(usernames)[:30],
            }

            # ── Cross-suspect correlations ────────────────────────────────────
            cross_correlations: list[dict] = []

            # Email correlation
            for email in emails:
                matched = [s for s in suspects if email.lower() in (s.input_value or "").lower()]
                if len(matched) > 1:
                    cross_correlations.append(
                        {
                            "type": "email_match",
                            "confidence": "high",
                            "description": f"Email '{email}' links {len(matched)} suspects",
                            "evidence": [s.input_value for s in matched],
                        }
                    )

            # Phone correlation
            for phone in phones:
                matched = [s for s in suspects if phone in (s.input_value or "")]
                if len(matched) > 1:
                    cross_correlations.append(
                        {
                            "type": "phone_match",
                            "confidence": "high",
                            "description": f"Phone '{phone}' links {len(matched)} suspects",
                            "evidence": [s.input_value for s in matched],
                        }
                    )

            # Username correlation across different platform findings
            # Build: username -> list of (suspect_id, source_name) pairs
            username_sources: dict[str, list[tuple]] = defaultdict(list)
            for f in all_findings:
                for uname in re.findall(r"@(\w{3,30})", f.value or ""):
                    username_sources[uname].append((f.suspect_id, f.source_name or "Unknown"))

            for uname, appearances in username_sources.items():
                unique_sources = {src for _, src in appearances}
                if len(unique_sources) >= 2:
                    cross_correlations.append(
                        {
                            "type": "username_match",
                            "confidence": "medium",
                            "description": f"Username '@{uname}' appears on {len(unique_sources)} platforms",
                            "evidence": list(unique_sources),
                        }
                    )

            # Location correlation
            location_sources: dict[str, list[str]] = defaultdict(list)
            for f in all_findings:
                for loc in re.findall(r"\b([A-Z][a-z]+(?:,\s*[A-Z][a-z]+)+)\b", f.value or ""):
                    location_sources[loc].append(f.source_name or "Unknown")

            for loc, src_list in location_sources.items():
                unique_srcs = set(src_list)
                if len(unique_srcs) >= 2:
                    cross_correlations.append(
                        {
                            "type": "location_match",
                            "confidence": "medium",
                            "description": f"Location '{loc}' found in {len(unique_srcs)} sources",
                            "evidence": loc,
                            "sources": list(unique_srcs),
                        }
                    )

            # Bio / profile text similarity (across GitHub/Reddit/Twitter bios)
            bio_findings = [
                f for f in all_findings if f.type in ("bio", "profile_bio", "description")
            ]
            if len(bio_findings) >= 2:
                for i, f1 in enumerate(bio_findings):
                    for f2 in bio_findings[i + 1 :]:
                        if f1.source_name == f2.source_name:
                            continue
                        sim = _text_similarity(f1.value or "", f2.value or "")
                        if sim >= 0.5:
                            cross_correlations.append(
                                {
                                    "type": "bio_match",
                                    "confidence": "high" if sim >= 0.75 else "medium",
                                    "description": f"Bio text {int(sim * 100)}% similar between {f1.source_name} and {f2.source_name}",
                                    "source1": f1.source_name,
                                    "source2": f2.source_name,
                                }
                            )

            results["correlations"] = cross_correlations[:20]
            results["statistics"] = {
                "total_suspects": len(suspects),
                "total_findings": len(all_findings),
                "extracted_emails": len(emails),
                "extracted_phones": len(phones),
                "extracted_usernames": len(usernames),
                "correlations_found": len(cross_correlations),
            }

            return results

        finally:
            db.close()

    def analyze_findings_direct(self, all_findings, suspect_ids: list) -> dict:
        """Run correlation analysis on pre-loaded Finding objects — no findings re-query."""
        results = {
            "correlations": [],
            "new_identifiers": {"emails": [], "usernames": [], "phones": []},
            "statistics": {},
        }
        db = SessionLocal()
        try:
            suspects = db.query(Suspect).filter(Suspect.id.in_(suspect_ids)).all()
        finally:
            db.close()
        if not suspects:
            return results

        emails: set = set()
        phones: set = set()
        usernames: set = set()
        locations: set = set()
        for f in all_findings:
            value = f.value or ""
            emails.update(re.findall(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", value))
            phones.update(re.findall(r"\+?\d[\d\s\-]{8,14}\d", value))
            usernames.update(re.findall(r"@(\w{3,30})", value))
            locations.update(re.findall(r"\b([A-Z][a-z]+(?:,\s*[A-Z][a-z]+)+)\b", value))
        results["new_identifiers"] = {
            "emails": list(emails)[:20],
            "phones": list(phones)[:10],
            "usernames": list(usernames)[:30],
        }

        cross_correlations = []
        for email in emails:
            matched = [s for s in suspects if email.lower() in (s.input_value or "").lower()]
            if len(matched) > 1:
                cross_correlations.append(
                    {
                        "type": "email_match",
                        "confidence": "high",
                        "description": f"Email '{email}' links {len(matched)} suspects",
                        "evidence": [s.input_value for s in matched],
                    }
                )
        for phone in phones:
            matched = [s for s in suspects if phone in (s.input_value or "")]
            if len(matched) > 1:
                cross_correlations.append(
                    {
                        "type": "phone_match",
                        "confidence": "high",
                        "description": f"Phone '{phone}' links {len(matched)} suspects",
                        "evidence": [s.input_value for s in matched],
                    }
                )
        username_sources = defaultdict(list)
        for f in all_findings:
            for uname in re.findall(r"@(\w{3,30})", f.value or ""):
                username_sources[uname].append((f.suspect_id, f.source_name or "Unknown"))
        for uname, appearances in username_sources.items():
            unique_sources = {src for _, src in appearances}
            if len(unique_sources) >= 2:
                cross_correlations.append(
                    {
                        "type": "username_match",
                        "confidence": "medium",
                        "description": f"Username '@{uname}' appears on {len(unique_sources)} platforms",
                        "evidence": list(unique_sources),
                    }
                )
        location_sources = defaultdict(list)
        for f in all_findings:
            for loc in re.findall(r"\b([A-Z][a-z]+(?:,\s*[A-Z][a-z]+)+)\b", f.value or ""):
                location_sources[loc].append(f.source_name or "Unknown")
        for loc, src_list in location_sources.items():
            if len(set(src_list)) >= 2:
                cross_correlations.append(
                    {
                        "type": "location_match",
                        "confidence": "medium",
                        "description": f"Location '{loc}' found in {len(set(src_list))} sources",
                        "evidence": loc,
                        "sources": list(set(src_list)),
                    }
                )
        bio_findings = [f for f in all_findings if f.type in ("bio", "profile_bio", "description")]
        if len(bio_findings) >= 2:
            for i, f1 in enumerate(bio_findings):
                for f2 in bio_findings[i + 1 :]:
                    if f1.source_name == f2.source_name:
                        continue
                    sim = _text_similarity(f1.value or "", f2.value or "")
                    if sim >= 0.5:
                        cross_correlations.append(
                            {
                                "type": "bio_match",
                                "confidence": "high" if sim >= 0.75 else "medium",
                                "description": f"Bio text {int(sim * 100)}% similar between {f1.source_name} and {f2.source_name}",
                                "source1": f1.source_name,
                                "source2": f2.source_name,
                            }
                        )
        results["correlations"] = cross_correlations[:20]
        results["statistics"] = {
            "total_suspects": len(suspects),
            "total_findings": len(all_findings),
            "extracted_emails": len(emails),
            "extracted_phones": len(phones),
            "extracted_usernames": len(usernames),
            "correlations_found": len(cross_correlations),
        }
        return results


def _text_similarity(a: str, b: str) -> float:
    """Rough word-overlap similarity score between two strings."""
    words_a = set(re.findall(r"\w+", a.lower()))
    words_b = set(re.findall(r"\w+", b.lower()))
    if not words_a or not words_b:
        return 0.0
    return len(words_a & words_b) / max(len(words_a | words_b), 1)


# Module-level convenience wrapper (used by graph_generator, pdf_report, etc.)
_engine = CorrelationEngine()


def analyze_correlations(suspect_ids_or_findings):
    """
    Flexible entry point — accepts:
      - a single suspect id (int)
      - a list of Finding ORM objects
      - a list of suspect ids (int)
    """
    if isinstance(suspect_ids_or_findings, int):
        return _engine.analyze_batch([suspect_ids_or_findings])

    if isinstance(suspect_ids_or_findings, list) and suspect_ids_or_findings:
        first = suspect_ids_or_findings[0]
        if hasattr(first, "suspect_id"):
            suspect_ids = list({f.suspect_id for f in suspect_ids_or_findings})
            return _engine.analyze_findings_direct(suspect_ids_or_findings, suspect_ids)

    return _engine.analyze_batch(list(suspect_ids_or_findings))
