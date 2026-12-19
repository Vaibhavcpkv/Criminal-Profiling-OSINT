"""
Search History Module
Manages recent scan history and provides quick access to previous scans.
"""

from typing import Dict, List, Optional

from sqlalchemy import func

from app.db import SessionLocal
from app.models import Finding, Suspect


def get_recent_scans(limit: int = 10) -> List[Dict]:
    """
    Return the *limit* most recent scans with finding counts — single aggregated query.
    """
    db = SessionLocal()
    try:
        rows = (
            db.query(Suspect, func.count(Finding.id).label("cnt"))
            .outerjoin(Finding, Finding.suspect_id == Suspect.id)
            .group_by(Suspect.id)
            .order_by(Suspect.created_at.desc())
            .limit(limit)
            .all()
        )
        return [
            {
                "id": s.id,
                "input_type": s.input_type,
                "input_value": s.input_value,
                "created_at": s.created_at,
                "findings_count": cnt,
                "batch_id": getattr(s, "batch_id", None),
                "display_text": f"{s.input_value} ({s.input_type}) - {cnt} findings",
            }
            for s, cnt in rows
        ]
    finally:
        db.close()


def clear_old_scans(keep_recent: int = 50) -> None:
    """Delete old scans, keeping only the most recent *keep_recent* entries."""
    db = SessionLocal()
    try:
        total = db.query(func.count(Suspect.id)).scalar()
        if total <= keep_recent:
            print("No old scans to delete")
            return

        # IDs to keep (the most recent ones)
        keep_ids = [
            r[0]
            for r in db.query(Suspect.id)
            .order_by(Suspect.created_at.desc())
            .limit(keep_recent)
            .all()
        ]
        deleted = (
            db.query(Suspect).filter(Suspect.id.notin_(keep_ids)).delete(synchronize_session=False)
        )
        db.commit()
        print(f"Deleted {deleted} old scans")
    finally:
        db.close()


def get_scan_by_id(suspect_id: int) -> Optional[Dict]:
    """Return scan details for *suspect_id*, or None if not found."""
    db = SessionLocal()
    try:
        row = (
            db.query(Suspect, func.count(Finding.id).label("cnt"))
            .outerjoin(Finding, Finding.suspect_id == Suspect.id)
            .filter(Suspect.id == suspect_id)
            .group_by(Suspect.id)
            .first()
        )
        if not row:
            return None
        s, cnt = row
        return {
            "id": s.id,
            "input_type": s.input_type,
            "input_value": s.input_value,
            "created_at": s.created_at,
            "findings_count": cnt,
        }
    finally:
        db.close()
