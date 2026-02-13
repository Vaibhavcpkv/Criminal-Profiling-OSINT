"""
JSON Exporter Module
Exports OSINT findings to structured JSON format
"""

import json
from datetime import datetime
from typing import Dict, List, Any
from pathlib import Path
from app.db import SessionLocal
from app.models import Suspect, Finding


class JSONExporter:
    """Handles export of OSINT data to JSON format"""
    
    def __init__(self, db_path: str = "osint.db"):
        """
        Initialize JSON exporter
        
        Args:
            db_path: Path to SQLite database (unused - using SQLAlchemy)
        """
        self.db_path = db_path
    
    def export_suspect(self, suspect_id: int, output_path: str = None) -> str:
        """
        Export all findings for a suspect to JSON
        
        Args:
            suspect_id: ID of suspect to export
            output_path: Custom output path (optional)
            
        Returns:
            Path to generated JSON file
        """
        db = SessionLocal()
        
        try:
            # Get suspect info using SQLAlchemy
            suspect = db.query(Suspect).filter(Suspect.id == suspect_id).first()
            
            if not suspect:
                raise ValueError(f"Suspect ID {suspect_id} not found")
            
            # Get all findings using SQLAlchemy
            findings = db.query(Finding).filter(
                Finding.suspect_id == suspect_id
            ).order_by(Finding.captured_at.desc()).all()
            
            # Build JSON structure
            export_data = {
                "metadata": {
                    "export_date": datetime.now().isoformat(),
                    "export_format": "OSINT_Profiler_v1.0",
                    "suspect_id": suspect_id,
                    "tool": "OSINT Profiler - Criminal Profiling Using OSINT"
                },
                "suspect": {
                    "input_type": suspect.input_type,
                    "input_value": suspect.input_value,
                    "scan_date": suspect.created_at.isoformat() if suspect.created_at else None,
                    "total_findings": len(findings)
                },
                "findings": [],
                "findings_by_source": {},
                "all_findings": []
            }
            
            # Process findings
            for finding in findings:
                finding_dict = {
                    "type": finding.type,
                    "value": finding.value,
                    "source_url": finding.source_url or "",
                    "captured_at": finding.captured_at.isoformat() if finding.captured_at else None,
                    "confidence": finding.confidence or "low"
                }
                
                source = finding.source_name or "Unknown"
                
                # Add to source-grouped findings
                if source not in export_data['findings_by_source']:
                    export_data['findings_by_source'][source] = []
                export_data['findings_by_source'][source].append(finding_dict)
                
                # Add to all_findings
                all_finding = {
                    "source": source,
                    "type": finding.type,
                    "value": finding.value,
                    "url": finding.source_url or "",
                    "timestamp": finding.captured_at.isoformat() if finding.captured_at else None,
                    "confidence": finding.confidence or "low"
                }
                export_data['all_findings'].append(all_finding)
                
                # Populate main findings array (high/medium confidence or all if < 50 total)
                if len(findings) <= 50:
                    # Small dataset - include everything
                    export_data['findings'].append({
                        "source": source,
                        "type": finding.type,
                        "value": finding.value,
                        "url": finding.source_url or "",
                        "timestamp": finding.captured_at.isoformat() if finding.captured_at else None,
                        "confidence": finding.confidence or "low"
                    })
                elif finding.confidence in ['high', 'medium']:
                    # Large dataset - only high/medium confidence in main findings
                    export_data['findings'].append({
                        "source": source,
                        "type": finding.type,
                        "value": finding.value,
                        "url": finding.source_url or "",
                        "timestamp": finding.captured_at.isoformat() if finding.captured_at else None,
                        "confidence": finding.confidence
                    })
            
            # Add statistics
            high_count = sum(1 for f in findings if f.confidence == 'high')
            medium_count = sum(1 for f in findings if f.confidence == 'medium')
            low_count = sum(1 for f in findings if f.confidence == 'low')
            
            export_data['statistics'] = {
                "total_findings": len(findings),
                "sources_count": len(export_data['findings_by_source']),
                "sources": list(export_data['findings_by_source'].keys()),
                "high_confidence_count": high_count,
                "medium_confidence_count": medium_count,
                "low_confidence_count": low_count
            }
            
            # Generate filename if not provided
            if not output_path:
                safe_value = suspect.input_value.replace('/', '_').replace('\\', '_')
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                output_path = f"OSINT_Export_{safe_value}_{timestamp}.json"
            
            # Write JSON file
            with open(output_path, 'w', encoding='utf-8') as f:
                json.dump(export_data, f, indent=2, ensure_ascii=False)
            
            return output_path
            
        finally:
            db.close()
    
    def export_batch(self, suspect_ids: List[int], output_path: str = None) -> str:
        """
        Export multiple suspects to single JSON file
        
        Args:
            suspect_ids: List of suspect IDs
            output_path: Custom output path (optional)
            
        Returns:
            Path to generated JSON file
        """
        db = SessionLocal()
        
        try:
            batch_data = {
                "metadata": {
                    "export_date": datetime.now().isoformat(),
                    "export_format": "OSINT_Profiler_Batch_v1.0",
                    "tool": "OSINT Profiler - Criminal Profiling Using OSINT",
                    "suspects_count": len(suspect_ids)
                },
                "suspects": []
            }
            
            total_findings = 0
            
            for suspect_id in suspect_ids:
                # Get suspect info using SQLAlchemy
                suspect = db.query(Suspect).filter(Suspect.id == suspect_id).first()
                
                if not suspect:
                    continue
                
                # Get findings using SQLAlchemy
                findings = db.query(Finding).filter(
                    Finding.suspect_id == suspect_id
                ).order_by(Finding.captured_at.desc()).all()
                
                suspect_export = {
                    "suspect_id": suspect_id,
                    "input_type": suspect.input_type,
                    "input_value": suspect.input_value,
                    "scan_date": suspect.created_at.isoformat() if suspect.created_at else None,
                    "findings_count": len(findings),
                    "findings": []
                }
                
                for finding in findings:
                    suspect_export['findings'].append({
                        "source": finding.source_name or "Unknown",
                        "type": finding.type,
                        "value": finding.value,
                        "url": finding.source_url or "",
                        "timestamp": finding.captured_at.isoformat() if finding.captured_at else None,
                        "confidence": finding.confidence or "low"
                    })
                
                batch_data['suspects'].append(suspect_export)
                total_findings += len(findings)
            
            batch_data['metadata']['total_findings'] = total_findings
            
            # Generate filename
            if not output_path:
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                output_path = f"OSINT_Batch_Export_{timestamp}.json"
            
            with open(output_path, 'w', encoding='utf-8') as f:
                json.dump(batch_data, f, indent=2, ensure_ascii=False)
            
            return output_path
            
        finally:
            db.close()


# ---------------- Backwards‑compatibility wrapper ----------------

_exporter_singleton = JSONExporter()


def export_to_json(suspect_id: int, output_dir: str) -> str:
    """
    Backwards compatible wrapper used by MainWindow.export_results().

    Exports the given suspect_id to JSON into output_dir and returns
    the full path to the generated JSON file.
    """
    import os
    from datetime import datetime

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"OSINT_Export_{suspect_id}_{timestamp}.json"
    output_path = os.path.join(output_dir, filename)

    return _exporter_singleton.export_suspect(suspect_id, output_path=output_path)
