# modules/correlation_engine.py

"""
Correlation Engine for OSINT Profiler
"""

from app.db import SessionLocal
from app.models import Suspect, Finding
import re
from typing import List, Dict, Any
from collections import defaultdict


class CorrelationEngine:
    """Analyzes correlations between OSINT findings"""
    
    def __init__(self):
        pass
    
    def analyze_batch(self, suspect_ids: List[int]) -> Dict[str, Any]:
        """
        Analyze correlations across multiple suspects using SQLAlchemy
        """
        results = {
            "correlations": [],
            "new_identifiers": {"emails": [], "usernames": [], "phones": []},
            "statistics": {}
        }
        
        db = SessionLocal()
        try:
            # Get all suspects and their findings
            suspects = db.query(Suspect).filter(
                Suspect.id.in_(suspect_ids)
            ).all()
            
            all_findings = db.query(Finding).filter(
                Finding.suspect_id.in_(suspect_ids)
            ).all()
            
            if not suspects:
                return results
            
            # Extract identifiers from findings
            emails = set()
            phones = set()
            usernames = set()
            
            for f in all_findings:
                value = f.value or ""
                
                # Extract emails
                email_matches = re.findall(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', value)
                emails.update(email_matches)
                
                # Extract phones
                phone_matches = re.findall(r'\+?\d{10,15}', value)
                phones.update(phone_matches)
                
                # Extract @usernames
                user_matches = re.findall(r'@(\w{3,20})', value)
                usernames.update(user_matches)
            
            results["new_identifiers"] = {
                "emails": list(emails)[:20],
                "phones": list(phones)[:10],
                "usernames": list(usernames)[:30]
            }
            
            # Simple cross-suspect correlations
            cross_correlations = []
            
            for email in emails:
                matching_suspects = [s for s in suspects if email.lower() in (s.input_value or "").lower()]
                if len(matching_suspects) > 1:
                    cross_correlations.append({
                        "type": "email_match",
                        "confidence": 0.95,
                        "description": f"Email '{email}' links {len(matching_suspects)} suspects",
                        "evidence": [s.input_value for s in matching_suspects]
                    })
            
            results["correlations"] = cross_correlations[:15]
            
            results["statistics"] = {
                "total_suspects": len(suspects),
                "total_findings": len(all_findings),
                "extracted_emails": len(emails),
                "extracted_phones": len(phones),
                "extracted_usernames": len(usernames)
            }
            
            return results
            
        finally:
            db.close()


# Backwards compatibility wrapper
_engine = CorrelationEngine()

def analyze_correlations(suspect_ids_or_findings):
    """
    Wrapper for graph_generator, pdf_report, unified_batch_report
    """
    # Case 1: Single integer
    if isinstance(suspect_ids_or_findings, int):
        return _engine.analyze_batch([suspect_ids_or_findings])
    
    # Case 2: List of Finding objects
    if isinstance(suspect_ids_or_findings, list) and len(suspect_ids_or_findings) > 0:
        first_item = suspect_ids_or_findings[0]
        
        if hasattr(first_item, 'suspect_id'):
            suspect_ids = list(set(f.suspect_id for f in suspect_ids_or_findings))
            return _engine.analyze_batch(suspect_ids)
    
    # Case 3: List of integers
    return _engine.analyze_batch(list(suspect_ids_or_findings))
