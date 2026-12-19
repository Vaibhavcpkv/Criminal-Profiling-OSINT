# scripts/view_db.py

from app.db import SessionLocal
from app.models import Finding, Suspect

db = SessionLocal()

print("=" * 60)
print("OSINT PROFILER DATABASE SUMMARY")
print("=" * 60)

# Count suspects
suspect_count = db.query(Suspect).count()
print(f"\n📊 Total Suspects: {suspect_count}")

# Show recent suspects
print("\n🔍 Recent Scans:")
recent = db.query(Suspect).order_by(Suspect.created_at.desc()).limit(10).all()
for s in recent:
    finding_count = db.query(Finding).filter(Finding.suspect_id == s.id).count()
    print(f"  ID {s.id}: {s.input_type.upper()} = '{s.input_value}' ({finding_count} findings)")

# Count findings by source
print("\n📋 Findings by Source:")
from sqlalchemy import func

source_stats = (
    db.query(Finding.source_name, func.count(Finding.id))
    .group_by(Finding.source_name)
    .order_by(func.count(Finding.id).desc())
    .all()
)
for source, count in source_stats:
    print(f"  {source}: {count}")

# Total findings
total_findings = db.query(Finding).count()
print(f"\n✅ Total Findings in Database: {total_findings}")

db.close()
