"""
Search History Module
Manages recent scan history and provides quick access to previous scans
"""

from typing import List, Dict
from app.db import SessionLocal
from app.models import Suspect

def get_recent_scans(limit: int = 10) -> List[Dict[str, any]]:
    """
    Get list of recent scans from database
    
    Args:
        limit: Maximum number of scans to return
        
    Returns:
        List of dictionaries with scan info
    """
    db = SessionLocal()
    try:
        suspects = (
            db.query(Suspect)
            .order_by(Suspect.created_at.desc())
            .limit(limit)
            .all()
        )
        
        history = []
        for suspect in suspects:
            # Count findings
            findings_count = len(suspect.findings)
            
            history.append({
                'id': suspect.id,
                'input_type': suspect.input_type,
                'input_value': suspect.input_value,
                'created_at': suspect.created_at,
                'findings_count': findings_count,
                'display_text': f"{suspect.input_value} ({suspect.input_type}) - {findings_count} findings"
            })
        
        return history
        
    finally:
        db.close()


def clear_old_scans(keep_recent: int = 50):
    """
    Delete old scans, keeping only the most recent ones
    
    Args:
        keep_recent: Number of recent scans to keep
    """
    db = SessionLocal()
    try:
        # Get all suspects ordered by date
        all_suspects = (
            db.query(Suspect)
            .order_by(Suspect.created_at.desc())
            .all()
        )
        
        # Delete old ones
        if len(all_suspects) > keep_recent:
            to_delete = all_suspects[keep_recent:]
            for suspect in to_delete:
                db.delete(suspect)
            db.commit()
            print(f"✅ Deleted {len(to_delete)} old scans")
        else:
            print("No old scans to delete")
            
    finally:
        db.close()


def get_scan_by_id(suspect_id: int) -> Dict[str, any]:
    """
    Get detailed info about a specific scan
    
    Args:
        suspect_id: ID of the suspect/scan
        
    Returns:
        Dictionary with scan details
    """
    db = SessionLocal()
    try:
        suspect = db.query(Suspect).filter(Suspect.id == suspect_id).first()
        
        if not suspect:
            return None
        
        return {
            'id': suspect.id,
            'input_type': suspect.input_type,
            'input_value': suspect.input_value,
            'created_at': suspect.created_at,
            'findings_count': len(suspect.findings)
        }
        
    finally:
        db.close()


if __name__ == "__main__":
    # Test the module
    print("=== Recent Scans ===")
    history = get_recent_scans(10)
    
    if history:
        for i, scan in enumerate(history, 1):
            print(f"{i}. {scan['display_text']}")
            print(f"   ID: {scan['id']} | Date: {scan['created_at']}")
    else:
        print("No scans found in database")
