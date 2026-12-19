"""
JSON Exporter Module
Exports OSINT findings to structured JSON format
"""

import json
from datetime import datetime
from pathlib import Path
from typing import List

from app.db import SessionLocal
from app.models import Finding, Suspect

# Valid confidence levels — anything else is normalised to "low"
_VALID_CONFIDENCES = {"high", "medium", "low"}


def _safe_confidence(raw) -> str:
    """Normalise confidence to one of high/medium/low."""
    if isinstance(raw, str) and raw.lower() in _VALID_CONFIDENCES:
        return raw.lower()
    return "low"


def _safe_extra_json(raw) -> dict:
    """Normalise extra_json: always return a dict (never None)."""
    if isinstance(raw, dict):
        return raw
    return {}


def _iso_timestamp(dt) -> str:
    """Consistent ISO-8601 with seconds precision."""
    if dt is None:
        return ""
    return dt.strftime("%Y-%m-%dT%H:%M:%S")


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
            findings = (
                db.query(Finding)
                .filter(Finding.suspect_id == suspect_id)
                .order_by(Finding.captured_at.desc())
                .all()
            )

            # Build JSON structure
            export_data = {
                "metadata": {
                    "export_date": _iso_timestamp(datetime.now()),
                    "export_format": "OSINT_Profiler_v1.0",
                    "suspect_id": suspect_id,
                    "tool": "OSINT Profiler - Criminal Profiling Using OSINT",
                },
                "suspect": {
                    "input_type": suspect.input_type,
                    "input_value": suspect.input_value,
                    "scan_date": _iso_timestamp(suspect.created_at),
                    "total_findings": len(findings),
                },
                "findings": [],
                "findings_by_source": {},
                "all_findings": [],
            }

            # Track filtering
            filtered_low_count = 0

            # Process findings
            for finding in findings:
                conf = _safe_confidence(finding.confidence)
                extra = _safe_extra_json(finding.extra_json)
                ts = _iso_timestamp(finding.captured_at)

                finding_dict = {
                    "type": finding.type,
                    "value": finding.value,
                    "source_url": finding.source_url or "",
                    "captured_at": ts,
                    "confidence": conf,
                    "extra_json": extra,
                }

                source = finding.source_name or "Unknown"

                # Add to source-grouped findings
                if source not in export_data["findings_by_source"]:
                    export_data["findings_by_source"][source] = []
                export_data["findings_by_source"][source].append(finding_dict)

                # Add to all_findings (always includes everything)
                all_finding = {
                    "source": source,
                    "type": finding.type,
                    "value": finding.value,
                    "url": finding.source_url or "",
                    "timestamp": ts,
                    "confidence": conf,
                    "extra_json": extra,
                }
                export_data["all_findings"].append(all_finding)

                # Populate main findings array (high/medium confidence or all if <= 50 total)
                if len(findings) <= 50:
                    # Small dataset - include everything
                    export_data["findings"].append(
                        {
                            "source": source,
                            "type": finding.type,
                            "value": finding.value,
                            "url": finding.source_url or "",
                            "timestamp": ts,
                            "confidence": conf,
                            "extra_json": extra,
                        }
                    )
                elif conf in ("high", "medium"):
                    # Large dataset - only high/medium confidence in main findings
                    export_data["findings"].append(
                        {
                            "source": source,
                            "type": finding.type,
                            "value": finding.value,
                            "url": finding.source_url or "",
                            "timestamp": ts,
                            "confidence": conf,
                            "extra_json": extra,
                        }
                    )
                else:
                    filtered_low_count += 1

            # Add statistics
            high_count = sum(1 for f in findings if _safe_confidence(f.confidence) == "high")
            medium_count = sum(1 for f in findings if _safe_confidence(f.confidence) == "medium")
            low_count = sum(1 for f in findings if _safe_confidence(f.confidence) == "low")

            export_data["statistics"] = {
                "total_findings": len(findings),
                "sources_count": len(export_data["findings_by_source"]),
                "sources": list(export_data["findings_by_source"].keys()),
                "high_confidence_count": high_count,
                "medium_confidence_count": medium_count,
                "low_confidence_count": low_count,
            }

            # Notify about filtering in metadata
            if filtered_low_count > 0:
                export_data["metadata"]["filtering_note"] = (
                    f"{filtered_low_count} low-confidence finding(s) excluded from "
                    f"'findings' array (51+ total). All findings are still available "
                    f"in 'all_findings' and 'findings_by_source'."
                )

            # Generate filename if not provided
            if not output_path:
                json_dir = Path("json_exports")
                json_dir.mkdir(parents=True, exist_ok=True)
                safe_value = suspect.input_value.replace("/", "_").replace("\\", "_")
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                output_path = str(json_dir / f"OSINT_Export_{safe_value}_{timestamp}.json")

            # Write JSON file
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(export_data, f, indent=2, ensure_ascii=False, default=str)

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
                    "export_date": _iso_timestamp(datetime.now()),
                    "export_format": "OSINT_Profiler_Batch_v1.0",
                    "tool": "OSINT Profiler - Criminal Profiling Using OSINT",
                    "suspects_count": len(suspect_ids),
                    "note": "Cross-suspect deduplication is not applied; "
                    "the same finding may appear under multiple suspects "
                    "if their scans discovered overlapping data.",
                },
                "suspects": [],
            }

            total_findings = 0

            for suspect_id in suspect_ids:
                # Get suspect info using SQLAlchemy
                suspect = db.query(Suspect).filter(Suspect.id == suspect_id).first()

                if not suspect:
                    continue

                # Get findings using SQLAlchemy
                findings = (
                    db.query(Finding)
                    .filter(Finding.suspect_id == suspect_id)
                    .order_by(Finding.captured_at.desc())
                    .all()
                )

                suspect_export = {
                    "suspect_id": suspect_id,
                    "input_type": suspect.input_type,
                    "input_value": suspect.input_value,
                    "scan_date": _iso_timestamp(suspect.created_at),
                    "findings_count": len(findings),
                    "findings": [],
                }

                for finding in findings:
                    conf = _safe_confidence(finding.confidence)
                    extra = _safe_extra_json(finding.extra_json)
                    ts = _iso_timestamp(finding.captured_at)

                    suspect_export["findings"].append(
                        {
                            "source": finding.source_name or "Unknown",
                            "type": finding.type,
                            "value": finding.value,
                            "url": finding.source_url or "",
                            "timestamp": ts,
                            "confidence": conf,
                            "extra_json": extra,
                        }
                    )

                batch_data["suspects"].append(suspect_export)
                total_findings += len(findings)

            batch_data["metadata"]["total_findings"] = total_findings

            # Generate filename
            if not output_path:
                json_dir = Path("json_exports")
                json_dir.mkdir(parents=True, exist_ok=True)
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                output_path = str(json_dir / f"OSINT_Batch_Export_{timestamp}.json")

            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(batch_data, f, indent=2, ensure_ascii=False, default=str)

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
