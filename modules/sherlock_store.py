from db.models import Finding
from db.session import SessionLocal
from datetime import datetime


def save_sherlock_findings(suspect_id, findings):
    db = SessionLocal()

    for f in findings:
        db.add(Finding(
            suspect_id=suspect_id,
            type=f["type"],
            value=f["value"],
            source_name=f["source"],
            source_url=f["url"],
            confidence=f["confidence"],
            captured_at=datetime.utcnow(),
            extra_json={"platform": f["platform"]}
        ))

    db.commit()
    db.close()
