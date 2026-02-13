# app/save.py
from typing import List, Dict, Optional, Any
from datetime import datetime
from app.db import SessionLocal
from app.models import Suspect, Finding


def get_or_create_suspect(input_type: str, input_value: str) -> int:
    """
    Returns existing suspect.id for (type,value) or creates one.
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
    custom_timestamp: Optional[datetime] = None,  # NEW: Support custom timestamps
) -> None:
    """
    Insert a single Finding row with optional custom timestamp.
    
    Args:
        suspect_id: ID of the suspect
        ftype: Type of finding
        value: Finding value/content
        source_url: URL where finding was discovered
        source_name: Name of the source
        confidence: Confidence level (low/medium/high)
        extra_json: Additional JSON data
        custom_timestamp: Custom timestamp (if None, uses current UTC time)
    """
    db = SessionLocal()
    try:
        f = Finding(
            suspect_id=suspect_id,
            type=ftype,
            value=value or "",
            source_url=source_url,
            source_name=source_name,
            confidence=confidence,
            extra_json=extra_json or None,
            captured_at=custom_timestamp if custom_timestamp else datetime.utcnow()  # NEW: Use custom or current time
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
    custom_timestamp: Optional[datetime] = None,  # NEW: Support custom timestamps for batch
) -> None:
    """
    Insert multiple Finding rows from a list of dicts.
    Each item should have at least a 'title' or 'snippet' or 'text'.
    
    Args:
        suspect_id: ID of the suspect
        items: List of finding dictionaries
        ftype: Type of findings
        source_name: Name of the source
        value_key_candidates: Keys to look for value in item dicts
        custom_timestamp: Custom timestamp for all findings (if None, uses current UTC time)
    """
    db = SessionLocal()
    try:
        value_keys = value_key_candidates or ["title", "snippet", "text", "value"]
        timestamp = custom_timestamp if custom_timestamp else datetime.utcnow()  # NEW: Use custom or current time
        
        for it in items:
            value = ""
            for k in value_keys:
                if it.get(k):
                    value = str(it[k])
                    break
            if not value and it:
                value = str(it)

            f = Finding(
                suspect_id=suspect_id,
                type=ftype,
                value=value[:2000],  # avoid huge blobs
                source_url=it.get("url") or it.get("link"),
                source_name=source_name,
                confidence=it.get("confidence") or "low",
                extra_json=it,
                captured_at=timestamp  # NEW: Use timestamp
            )
            db.add(f)
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
