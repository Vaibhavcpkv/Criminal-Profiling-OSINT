# app/save.py
from datetime import datetime
from typing import Any, Dict, List, Optional

from app.db import SessionLocal
from app.models import Finding, Suspect

_VALID_CONFIDENCES = {"high", "medium", "low"}


def _normalise_confidence(raw) -> str:
    """Ensure confidence is always one of high/medium/low."""
    if isinstance(raw, str) and raw.lower() in _VALID_CONFIDENCES:
        return raw.lower()
    return "low"


def get_or_create_suspect(input_type: str, input_value: str) -> int:
    """
    Return the existing Suspect.id for (type, value), or create and return a new one.
    """
    db = SessionLocal()
    try:
        existing = (
            db.query(Suspect)
            .filter(Suspect.input_type == input_type, Suspect.input_value == input_value)
            .first()
        )
        if existing:
            return existing.id

        s = Suspect(input_type=input_type, input_value=input_value)
        db.add(s)
        db.commit()
        db.refresh(s)
        return s.id
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def add_finding(
    suspect_id: int,
    ftype: str,
    value: str,
    source_url: Optional[str] = None,
    source_name: Optional[str] = None,
    confidence: str = "low",
    extra_json: Optional[Dict[str, Any]] = None,
    custom_timestamp: Optional[datetime] = None,
) -> None:
    """
    Insert a single Finding row, skipping duplicates (same suspect_id + type + value).
    """
    db = SessionLocal()
    try:
        exists = (
            db.query(Finding.id)
            .filter(
                Finding.suspect_id == suspect_id,
                Finding.type == ftype,
                Finding.value == (value or ""),
            )
            .first()
        )
        if exists:
            return  # duplicate — skip silently

        f = Finding(
            suspect_id=suspect_id,
            type=ftype,
            value=value or "",
            source_url=source_url,
            source_name=source_name,
            confidence=_normalise_confidence(confidence),
            extra_json=extra_json if isinstance(extra_json, dict) and extra_json else {},
            captured_at=custom_timestamp if custom_timestamp else datetime.now(),
        )
        db.add(f)
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def add_findings_batch(
    suspect_id: int,
    items: List[Dict[str, Any]],
    ftype: str,
    source_name: str,
    value_key_candidates: Optional[List[str]] = None,
    custom_timestamp: Optional[datetime] = None,
) -> None:
    """
    Insert multiple Finding rows from a list of dicts, skipping duplicates.
    """
    db = SessionLocal()
    try:
        value_keys = value_key_candidates or ["title", "snippet", "text", "value"]
        timestamp = custom_timestamp if custom_timestamp else datetime.now()

        # Pre-load existing (type, value) pairs for this suspect to avoid N queries
        existing_pairs = {
            (r.type, r.value)
            for r in db.query(Finding.type, Finding.value)
            .filter(Finding.suspect_id == suspect_id, Finding.type == ftype)
            .all()
        }

        new_findings = []
        for it in items:
            value = ""
            for k in value_keys:
                if it.get(k):
                    value = str(it[k])
                    break
            if not value and it:
                value = str(it)

            # Truncate to avoid huge blobs
            value = value[:2000]

            if (ftype, value) in existing_pairs:
                continue  # duplicate
            existing_pairs.add((ftype, value))

            new_findings.append(
                Finding(
                    suspect_id=suspect_id,
                    type=ftype,
                    value=value,
                    source_url=it.get("url") or it.get("link"),
                    source_name=source_name,
                    confidence=_normalise_confidence(it.get("confidence")),
                    extra_json=it,
                    captured_at=timestamp,
                )
            )

        if new_findings:
            db.bulk_save_objects(new_findings)
            db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
